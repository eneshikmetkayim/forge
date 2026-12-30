//! Integration tests for Phase 35A Pillar 2:
//! Deterministic virtual-clock `AlertRuleEngine` and bounded redacting `BatchSpanProcessor`.

use std::thread;

use forge_foundation::Result;
use forge_telemetry::{
    AlertEventKind, AlertRule, AlertRuleEngine, AlertSeverity, AlertState, BatchProcessorMetrics,
    BatchSpanProcessor, Comparator, DEFAULT_REDACTED_VALUE, DropPolicy, ERR_INVALID_ALERT_RULE,
    ERR_INVALID_BATCH_PROCESSOR, InMemorySpanExporter, SpanRecord, TelemetryRedactor,
};

fn make_span(id_num: u64, name: &str) -> Result<SpanRecord> {
    let span_id = format!("{:016x}", id_num + 1);
    Ok(SpanRecord::new(
        "4bf92f3577b34da6a3ce929d0e0e4736",
        span_id,
        None,
        name,
        10_000 + id_num,
        250,
    )?
    .with_attribute("service.name", "forge-api")
    .with_attribute("db.password", "s3cr3t-pw")
    .with_attribute("http.header.authorization", "Bearer jwt-token")
    .with_attribute("client_api_key", "key-999"))
}

#[test]
fn alert_engine_full_lifecycle_pending_reset_and_cooldown_hysteresis() -> Result<()> {
    let mut engine = AlertRuleEngine::new();
    engine.add_rule(AlertRule {
        id: "latency-p99".to_owned(),
        metric_name: "http_p99_ms".to_owned(),
        comparator: Comparator::Gt,
        threshold: 250.0,
        for_duration_ms: 3_000,
        severity: AlertSeverity::Warning,
        cooldown_ms: 10_000,
    })?;

    // Transient spike enters Pending then resets cleanly to Inactive before for_duration_ms.
    assert_eq!(engine.evaluate("http_p99_ms", 300.0, 1_000), Vec::new());
    assert_eq!(
        engine.state("latency-p99"),
        Some(AlertState::Pending {
            pending_since_ms: 1_000
        })
    );
    assert_eq!(engine.evaluate("http_p99_ms", 120.0, 2_500), Vec::new());
    assert_eq!(engine.state("latency-p99"), Some(AlertState::Inactive));
    assert_eq!(engine.events_emitted(), 0);

    // Sustained breach: Inactive -> Pending (t=5000) -> Firing (t=8000).
    assert_eq!(engine.evaluate("http_p99_ms", 260.0, 5_000), Vec::new());
    assert_eq!(engine.evaluate("http_p99_ms", 280.0, 7_999), Vec::new());
    let fired = engine.evaluate("http_p99_ms", 310.0, 8_000);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].rule_id, "latency-p99");
    assert_eq!(fired[0].severity, AlertSeverity::Warning);
    assert_eq!(fired[0].kind, AlertEventKind::Firing);
    assert_eq!(fired[0].timestamp_ms, 8_000);
    assert_eq!(engine.firing_rules().len(), 1);

    // Continuous firing does not spam duplicate Firing events.
    assert_eq!(engine.evaluate("http_p99_ms", 400.0, 9_000), Vec::new());

    // Resolution emits Resolved and starts 10_000 ms cooldown [10_000..20_000).
    let resolved = engine.evaluate("http_p99_ms", 180.0, 10_000);
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].kind, AlertEventKind::Resolved);
    assert_eq!(engine.firing_rules(), Vec::<&AlertRule>::new());

    // Flapping above and below threshold during cooldown is suppressed.
    for t in [11_000_u64, 14_000, 17_000, 19_999] {
        assert_eq!(engine.evaluate("http_p99_ms", 500.0, t), Vec::new());
        assert!(matches!(
            engine.state("latency-p99"),
            Some(AlertState::Resolved {
                resolved_at_ms: 10_000,
                cooldown_until_ms: 20_000
            })
        ));
    }

    // After cooldown expires at t=20_000, a new breach enters Pending again and fires at t=23_000.
    assert_eq!(engine.evaluate("http_p99_ms", 350.0, 20_000), Vec::new());
    assert_eq!(
        engine.state("latency-p99"),
        Some(AlertState::Pending {
            pending_since_ms: 20_000
        })
    );
    let refired = engine.evaluate("http_p99_ms", 360.0, 23_000);
    assert_eq!(refired.len(), 1);
    assert_eq!(refired[0].kind, AlertEventKind::Firing);
    assert_eq!(engine.events_emitted(), 3);
    Ok(())
}

#[test]
fn alert_engine_handles_all_comparators_severities_and_validation() -> Result<()> {
    let mut engine = AlertRuleEngine::new();

    // Validation rejects blank ID, blank metric, non-finite threshold, and duplicates.
    assert_eq!(
        engine
            .add_rule(AlertRule {
                id: "  ".to_owned(),
                metric_name: "m".to_owned(),
                comparator: Comparator::Gt,
                threshold: 1.0,
                for_duration_ms: 0,
                severity: AlertSeverity::Info,
                cooldown_ms: 0,
            })
            .err()
            .map(|e| e.code()),
        Some(ERR_INVALID_ALERT_RULE)
    );
    assert_eq!(
        engine
            .add_rule(AlertRule {
                id: "nan-rule".to_owned(),
                metric_name: "m".to_owned(),
                comparator: Comparator::Lt,
                threshold: f64::NAN,
                for_duration_ms: 0,
                severity: AlertSeverity::Info,
                cooldown_ms: 0,
            })
            .err()
            .map(|e| e.code()),
        Some(ERR_INVALID_ALERT_RULE)
    );

    engine.add_rule(AlertRule {
        id: "disk-low-info".to_owned(),
        metric_name: "disk_free_pct".to_owned(),
        comparator: Comparator::Le,
        threshold: 20.0,
        for_duration_ms: 0,
        severity: AlertSeverity::Info,
        cooldown_ms: 0,
    })?;
    engine.add_rule(AlertRule {
        id: "disk-low-crit".to_owned(),
        metric_name: "disk_free_pct".to_owned(),
        comparator: Comparator::Lt,
        threshold: 5.0,
        for_duration_ms: 0,
        severity: AlertSeverity::Critical,
        cooldown_ms: 0,
    })?;

    // Duplicate rule ID rejected.
    assert_eq!(
        engine
            .add_rule(AlertRule {
                id: "disk-low-crit".to_owned(),
                metric_name: "disk_free_pct".to_owned(),
                comparator: Comparator::Ge,
                threshold: 99.0,
                for_duration_ms: 0,
                severity: AlertSeverity::Critical,
                cooldown_ms: 0,
            })
            .err()
            .map(|e| e.code()),
        Some(ERR_INVALID_ALERT_RULE)
    );

    // Value = 4.0 breaches both rules in sorted ID order (`disk-low-crit` before `disk-low-info`).
    let events = engine.evaluate_batch(&[("disk_free_pct", 4.0), ("unrelated", 999.0)], 100);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].rule_id, "disk-low-crit");
    assert_eq!(events[0].severity, AlertSeverity::Critical);
    assert_eq!(events[1].rule_id, "disk-low-info");
    assert_eq!(events[1].severity, AlertSeverity::Info);
    assert_eq!(engine.rule_count(), 2);
    assert!(engine.remove_rule("disk-low-info"));
    assert_eq!(engine.rule_count(), 1);
    Ok(())
}

#[test]
fn batch_span_processor_drop_oldest_redacts_and_flushes_exact_batches() -> Result<()> {
    let redactor = TelemetryRedactor::new().with_pattern("ssn");
    let processor = BatchSpanProcessor::with_redactor(4, 2, DropPolicy::DropOldest, redactor)?;

    for i in 0..6_u64 {
        let span = make_span(i, &format!("span-{i}"))?.with_attribute("user.ssn", "123-45-6789");
        assert!(processor.enqueue(span));
    }

    // Queue capacity 4: span-0 and span-1 were evicted under DropOldest.
    assert_eq!(processor.pending_len(), 4);
    assert_eq!(processor.enqueued(), 6);
    assert_eq!(processor.dropped(), 2);
    assert_eq!(processor.exported(), 0);
    assert_eq!(processor.batches_flushed(), 0);

    let exporter = InMemorySpanExporter::new(16)?;
    let n1 = processor.flush_batch_to(&exporter);
    assert_eq!(n1, 2);
    assert_eq!(processor.batches_flushed(), 1);

    let remaining_batches = processor.flush_all();
    assert_eq!(remaining_batches.len(), 1);
    assert_eq!(remaining_batches[0].len(), 2);
    assert!(processor.is_empty());

    let exported_first = exporter.snapshot();
    assert_eq!(exported_first[0].name, "span-2");
    assert_eq!(exported_first[1].name, "span-3");
    assert_eq!(remaining_batches[0][0].name, "span-4");
    assert_eq!(remaining_batches[0][1].name, "span-5");

    // Verify default + custom sensitive keys were scrubbed before export.
    for span in exported_first.iter().chain(remaining_batches[0].iter()) {
        assert_eq!(
            span.attributes.get("service.name").map(String::as_str),
            Some("forge-api")
        );
        for key in [
            "db.password",
            "http.header.authorization",
            "client_api_key",
            "user.ssn",
        ] {
            assert_eq!(
                span.attributes.get(key).map(String::as_str),
                Some(DEFAULT_REDACTED_VALUE),
                "expected `{key}` to be redacted"
            );
        }
    }

    assert_eq!(
        processor.metrics(),
        BatchProcessorMetrics {
            enqueued: 6,
            exported: 4,
            dropped: 2,
            batches_flushed: 2,
        }
    );
    Ok(())
}

#[test]
fn batch_span_processor_drop_newest_and_concurrent_producers_are_atomic() -> Result<()> {
    assert_eq!(
        BatchSpanProcessor::new(0, 1, DropPolicy::DropNewest)
            .err()
            .map(|e| e.code()),
        Some(ERR_INVALID_BATCH_PROCESSOR)
    );

    let processor = BatchSpanProcessor::new(16, 5, DropPolicy::DropNewest)?;
    let mut handles = Vec::new();
    for worker in 0..4_u64 {
        let p = processor.clone();
        handles.push(thread::spawn(move || {
            for seq in 0..20_u64 {
                if let Ok(span) = make_span(worker * 100 + seq, &format!("w{worker}-{seq}")) {
                    let _ = p.enqueue(span);
                }
            }
        }));
    }

    let mut total_drained = 0_usize;
    for _ in 0..10 {
        total_drained += processor.flush_batch().len();
    }

    for handle in handles {
        assert!(handle.join().is_ok());
    }

    for batch in processor.flush_all() {
        assert!(batch.len() <= 5);
        total_drained += batch.len();
    }

    let metrics = processor.metrics();
    assert_eq!(metrics.enqueued + metrics.dropped, 80);
    assert_eq!(metrics.exported, metrics.enqueued);
    assert_eq!(usize::try_from(metrics.exported).ok(), Some(total_drained));
    assert!(processor.is_empty());
    Ok(())
}
