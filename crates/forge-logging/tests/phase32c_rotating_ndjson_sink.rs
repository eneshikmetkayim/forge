//! Phase 32C integration tests for `forge-logging`:
//! - Size-based `RotatingNdjsonSink` writing redacted NDJSON lines, rotating
//!   `app.ndjson -> app.ndjson.1 -> app.ndjson.2`, pruning backups beyond
//!   `max_backups`, exposing `flush()` + rotation counter metrics, and working
//!   both directly and as a `tracing_subscriber::Layer`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_foundation::Result;
use forge_logging::{
    ERR_INVALID_LOG_CONFIG, LogCorrelation, LogLevel, REDACTED_VALUE, RotatingNdjsonSink,
    RotatingSinkConfig,
};
use tracing_subscriber::layer::SubscriberExt;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "forge_logging_p32c_{}_{}_{}",
        std::process::id(),
        tag,
        seq
    ))
}

#[test]
fn rotating_sink_rejects_invalid_config_parameters() {
    let dir = unique_temp_dir("invalid");
    for bad in [
        RotatingSinkConfig::new(&dir, "app.ndjson", 0, 2),
        RotatingSinkConfig::new(&dir, "", 256, 2),
        RotatingSinkConfig::new(&dir, "../escape.ndjson", 256, 2),
        RotatingSinkConfig::new(&dir, "nested/app.ndjson", 256, 2),
    ] {
        let err = RotatingNdjsonSink::new(bad).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_INVALID_LOG_CONFIG);
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rotating_ndjson_sink_redacts_secrets_rotates_atomically_and_prunes_backups() -> Result<()> {
    let dir = unique_temp_dir("rotate");
    let _ = fs::remove_dir_all(&dir);

    // Each redacted NDJSON line is ~190 bytes; max_file_bytes = 240 triggers
    // deterministic rotation on every subsequent write after the first line.
    let config = RotatingSinkConfig::new(&dir, "app.ndjson", 240, 2);
    let sink = RotatingNdjsonSink::new(config)?;
    let correlation = LogCorrelation::new()
        .with_service("forge-demo")
        .with_trace_id("11111111222222223333333344444444");

    let fake_secret = "demo-placeholder-secret-value";
    let fake_token = "demo-placeholder-token-value";

    for seq in 1..=5_u32 {
        let mut fields = BTreeMap::new();
        fields.insert("seq".to_owned(), seq.to_string());
        fields.insert("password".to_owned(), fake_secret.to_owned());
        fields.insert("access_Token".to_owned(), fake_token.to_owned());
        fields.insert("tenant".to_owned(), "acme-test".to_owned());

        sink.write_record(
            LogLevel::Info,
            "forge_logging::test",
            format!("event-{seq}"),
            fields,
            &correlation,
        )?;
    }
    sink.flush()?;

    let metrics = sink.metrics();
    assert_eq!(metrics.lines_written, 5);
    assert_eq!(sink.rotation_count(), 4);
    assert_eq!(metrics.rotations, 4);
    assert_eq!(metrics.pruned_backups, 2);
    assert_eq!(metrics.write_errors, 0);

    // Active file holds newest event (5), .1 holds (4), .2 holds (3), and .3 MUST NOT exist!
    let active_content = fs::read_to_string(sink.active_path()).unwrap_or_default();
    let backup1_content = fs::read_to_string(sink.backup_path(1)).unwrap_or_default();
    let backup2_content = fs::read_to_string(sink.backup_path(2)).unwrap_or_default();
    assert!(!sink.backup_path(3).exists());

    assert!(active_content.contains("\"message\":\"event-5\""));
    assert!(backup1_content.contains("\"message\":\"event-4\""));
    assert!(backup2_content.contains("\"message\":\"event-3\""));

    // Verify redaction across active and backup NDJSON files (zero secret leakage).
    for content in [&active_content, &backup1_content, &backup2_content] {
        assert!(!content.contains(fake_secret));
        assert!(!content.contains(fake_token));
        assert!(content.contains(&format!("\"password\":\"{REDACTED_VALUE}\"")));
        assert!(content.contains(&format!("\"access_Token\":\"{REDACTED_VALUE}\"")));
        assert!(content.contains("\"tenant\":\"acme-test\""));
        assert!(content.contains("\"service\":\"forge-demo\""));
        assert_eq!(content.lines().count(), 1);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn rotating_ndjson_sink_integrates_as_tracing_layer() -> Result<()> {
    let dir = unique_temp_dir("tracing_layer");
    let _ = fs::remove_dir_all(&dir);

    let config = RotatingSinkConfig::new(&dir, "service.ndjson", 4096, 1)
        .with_min_level(LogLevel::Info)
        .with_correlation(LogCorrelation::new().with_service("forge-api"));
    let sink = RotatingNdjsonSink::new(config)?;
    let subscriber = tracing_subscriber::registry().with(sink.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::debug!(step = "ignored", "debug message below min_level");
        tracing::info!(
            request_id = "req-99",
            authorization = "placeholder-bearer-val",
            "handled request"
        );
    });
    sink.flush()?;

    assert_eq!(sink.metrics().lines_written, 1);
    let content = fs::read_to_string(sink.active_path()).unwrap_or_default();
    assert!(content.contains("\"message\":\"handled request\""));
    assert!(content.contains("\"request_id\":\"req-99\""));
    assert!(content.contains(&format!("\"authorization\":\"{REDACTED_VALUE}\"")));
    assert!(!content.contains("placeholder-bearer-val"));
    assert!(!content.contains("debug message below min_level"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
