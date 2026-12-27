//! Phase 26A integration tests for layered configuration profiles, provenance
//! tracking, automatic secret redaction in snapshots/JSON/diffs, and profile switching.

#![forbid(unsafe_code)]

use forge_config::{
    ConfigDiffKind, ConfigProfile, LAYER_DEFAULT, LAYER_ENV, LAYER_OVERRIDE, LAYER_PROFILE,
    LayeredConfig, REDACTED_VALUE, SecretKeyPolicy, diff_layers,
};
use forge_foundation::Result;
use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct ServiceSection {
    host: String,
    port: u16,
    log_level: String,
}

#[test]
fn layered_precedence_provenance_and_profile_switching() -> Result<()> {
    let mut cfg = LayeredConfig::new(ConfigProfile::Development)
        .with_default_layer([
            ("service:host", "127.0.0.1"),
            ("service:port", "8080"),
            ("service:log_level", "info"),
            ("feature:debug_ui", "false"),
            ("auth:jwt_secret", "dev-default-secret-000"),
        ])
        .with_profile_layer(
            ConfigProfile::Development,
            [
                ("service:log_level", "debug"),
                ("feature:debug_ui", "true"),
                ("database:password", "dev-db-pass-111"),
            ],
        )
        .with_profile_layer(
            ConfigProfile::Staging,
            [
                ("service:host", "staging.internal"),
                ("service:log_level", "info"),
                ("database:password", "staging-db-pass-222"),
            ],
        )
        .with_profile_layer(
            ConfigProfile::Production,
            [
                ("service:host", "api.forge.example"),
                ("service:log_level", "warn"),
                ("database:password", "prod-db-pass-333"),
            ],
        )
        .with_profile_layer(
            ConfigProfile::Custom("canary".to_owned()),
            [
                ("service:host", "canary.forge.example"),
                ("feature:canary_flag", "true"),
            ],
        )
        .with_env_prefix_iter(
            "FORGE_",
            [
                ("FORGE_SERVICE__PORT", "9090"),
                ("FORGE_AUTH__JWT_SECRET", "env-jwt-secret-999"),
                ("UNRELATED_ENV", "ignored"),
            ],
        )
        .with_override_layer([("service:port", "9443")]);

    // Verify Development precedence & exact provenance per key
    assert_eq!(cfg.active_profile(), &ConfigProfile::Development);
    assert_eq!(cfg.get_str("service:host"), Some("127.0.0.1"));
    assert_eq!(cfg.provenance("service:host"), Some(LAYER_DEFAULT));
    assert_eq!(cfg.get_str("service:log_level"), Some("debug"));
    assert_eq!(cfg.provenance("service:log_level"), Some(LAYER_PROFILE));
    assert_eq!(cfg.get_str("auth:jwt_secret"), Some("env-jwt-secret-999"));
    assert_eq!(cfg.provenance("auth:jwt_secret"), Some(LAYER_ENV));
    assert_eq!(cfg.get_str("service:port"), Some("9443"));
    assert_eq!(cfg.provenance("service:port"), Some(LAYER_OVERRIDE));
    assert_eq!(cfg.get_str("unrelated_env"), None);

    // Typed ConfigRoot binding works cleanly from LayeredConfig
    let root = cfg.to_config_root()?;
    let svc: ServiceSection = root.bind_section("service")?;
    assert_eq!(
        svc,
        ServiceSection {
            host: "127.0.0.1".to_owned(),
            port: 9443,
            log_level: "debug".to_owned(),
        }
    );

    // Switch to Production: profile keys update while env & override retain higher precedence
    cfg.switch_profile(ConfigProfile::Production);
    assert_eq!(cfg.active_profile(), &ConfigProfile::Production);
    assert_eq!(cfg.get_str("service:host"), Some("api.forge.example"));
    assert_eq!(cfg.provenance("service:host"), Some(LAYER_PROFILE));
    assert_eq!(cfg.get_str("service:log_level"), Some("warn"));
    assert_eq!(cfg.get_str("feature:debug_ui"), Some("false"));
    assert_eq!(cfg.provenance("feature:debug_ui"), Some(LAYER_DEFAULT));
    assert_eq!(cfg.get_str("service:port"), Some("9443"));
    assert_eq!(cfg.provenance("service:port"), Some(LAYER_OVERRIDE));

    // Switch to Custom("canary")
    cfg.switch_profile(ConfigProfile::Custom("canary".to_owned()));
    assert_eq!(cfg.get_str("service:host"), Some("canary.forge.example"));
    assert_eq!(cfg.get_str("feature:canary_flag"), Some("true"));
    assert_eq!(cfg.provenance("feature:canary_flag"), Some(LAYER_PROFILE));
    Ok(())
}

#[test]
fn redacted_snapshot_json_and_debug_never_leak_secrets() -> Result<()> {
    let policy = SecretKeyPolicy::new()
        .with_secret_key("custom:signing_salt")
        .with_pattern("bearer");

    let cfg = LayeredConfig::new(ConfigProfile::Production)
        .with_secret_policy(policy)
        .with_default_layer([
            ("service:name", "forge-gateway"),
            ("auth:client_secret", "plain-client-secret-xyz"),
            ("db:password", "plain-db-password-xyz"),
            ("legacy:passwd", "plain-legacy-passwd-xyz"),
            ("oauth:access_token", "plain-oauth-token-xyz"),
            ("stripe:api_key", "plain-stripe-api-key-xyz"),
            ("maps:apiKey", "plain-maps-apikey-xyz"),
            ("tls:private_key", "plain-tls-private-key-xyz"),
            ("cloud:credential_json", "plain-cloud-cred-xyz"),
            ("custom:signing_salt", "plain-explicit-salt-xyz"),
            ("upstream:bearer_header", "plain-custom-pattern-xyz"),
        ])
        .with_profile_layer(ConfigProfile::Production, [("service:workers", "16")]);

    let snapshot = cfg.redacted_snapshot();
    assert_eq!(snapshot.active_profile(), &ConfigProfile::Production);

    let map = snapshot.to_redacted_map();
    assert_eq!(
        map.get("service:name").map(String::as_str),
        Some("forge-gateway")
    );
    assert_eq!(map.get("service:workers").map(String::as_str), Some("16"));

    let secret_keys = [
        "auth:client_secret",
        "db:password",
        "legacy:passwd",
        "oauth:access_token",
        "stripe:api_key",
        "maps:apiKey",
        "tls:private_key",
        "cloud:credential_json",
        "custom:signing_salt",
        "upstream:bearer_header",
    ];
    for key in secret_keys {
        assert_eq!(
            map.get(key).map(String::as_str),
            Some(REDACTED_VALUE),
            "expected key '{key}' to be redacted in map"
        );
        let entry = snapshot.get(key);
        assert!(entry.is_some());
        if let Some(e) = entry {
            assert!(e.redacted);
            assert_eq!(e.value, REDACTED_VALUE);
            assert_eq!(e.source_layer, LAYER_DEFAULT);
        }
    }

    let json = snapshot.to_redacted_json()?;
    let debug_str = format!("{cfg:?}");
    let snap_dbg = format!("{snapshot:?}");

    assert!(json.contains("forge-gateway"));
    assert!(json.contains(LAYER_PROFILE));
    assert!(json.contains(REDACTED_VALUE));

    let forbidden_plaintexts = [
        "plain-client-secret-xyz",
        "plain-db-password-xyz",
        "plain-legacy-passwd-xyz",
        "plain-oauth-token-xyz",
        "plain-stripe-api-key-xyz",
        "plain-maps-apikey-xyz",
        "plain-tls-private-key-xyz",
        "plain-cloud-cred-xyz",
        "plain-explicit-salt-xyz",
        "plain-custom-pattern-xyz",
    ];
    for leak in forbidden_plaintexts {
        assert!(!json.contains(leak), "JSON snapshot leaked '{leak}'");
        assert!(
            !debug_str.contains(leak),
            "LayeredConfig Debug leaked '{leak}'"
        );
        assert!(
            !snap_dbg.contains(leak),
            "RedactedSnapshot Debug leaked '{leak}'"
        );
    }
    Ok(())
}

#[test]
fn diff_layers_tracks_added_modified_removed_and_redacts_rotated_secrets() {
    let before = LayeredConfig::new(ConfigProfile::Staging)
        .with_default_layer([
            ("service:host", "staging.local"),
            ("service:port", "8080"),
            ("obsolete:flag", "true"),
            ("db:password", "old-staging-password-123"),
            ("old:api_token", "removed-secret-token-456"),
        ])
        .with_profile_layer(ConfigProfile::Staging, [("service:workers", "4")]);

    let after = LayeredConfig::new(ConfigProfile::Production)
        .with_default_layer([
            ("service:host", "staging.local"),
            ("service:port", "8080"),
            ("db:password", "new-production-password-789"),
        ])
        .with_profile_layer(
            ConfigProfile::Production,
            [
                ("service:host", "prod.example.com"),
                ("service:workers", "16"),
                ("new:credential_secret", "brand-new-secret-000"),
                ("telemetry:enabled", "true"),
            ],
        );

    let diffs = diff_layers(&before, &after);
    assert_eq!(diffs, before.diff(&after));

    // Unchanged key "service:port" must NOT appear in diff
    assert!(!diffs.iter().any(|d| d.key == "service:port"));

    // Modified non-secret value + provenance layer change
    let host_diff = diffs.iter().find(|d| d.key == "service:host");
    assert!(host_diff.is_some());
    if let Some(d) = host_diff {
        assert_eq!(d.kind, ConfigDiffKind::Modified);
        assert_eq!(d.before_value.as_deref(), Some("staging.local"));
        assert_eq!(d.after_value.as_deref(), Some("prod.example.com"));
        assert_eq!(d.before_layer.as_deref(), Some(LAYER_DEFAULT));
        assert_eq!(d.after_layer.as_deref(), Some(LAYER_PROFILE));
        assert!(!d.redacted);
    }

    // Modified secret: rotation IS detected, while BOTH values are redacted!
    let pass_diff = diffs.iter().find(|d| d.key == "db:password");
    assert!(pass_diff.is_some());
    if let Some(d) = pass_diff {
        assert_eq!(d.kind, ConfigDiffKind::Modified);
        assert_eq!(d.before_value.as_deref(), Some(REDACTED_VALUE));
        assert_eq!(d.after_value.as_deref(), Some(REDACTED_VALUE));
        assert!(d.redacted);
    }

    // Added secret: redacted
    let added_secret = diffs.iter().find(|d| d.key == "new:credential_secret");
    assert!(added_secret.is_some());
    if let Some(d) = added_secret {
        assert_eq!(d.kind, ConfigDiffKind::Added);
        assert_eq!(d.before_value, None);
        assert_eq!(d.after_value.as_deref(), Some(REDACTED_VALUE));
        assert_eq!(d.after_layer.as_deref(), Some(LAYER_PROFILE));
        assert!(d.redacted);
    }

    // Added non-secret: exact value preserved
    let added_plain = diffs.iter().find(|d| d.key == "telemetry:enabled");
    assert!(added_plain.is_some());
    if let Some(d) = added_plain {
        assert_eq!(d.kind, ConfigDiffKind::Added);
        assert_eq!(d.after_value.as_deref(), Some("true"));
        assert!(!d.redacted);
    }

    // Removed secret & removed non-secret
    let removed_secret = diffs.iter().find(|d| d.key == "old:api_token");
    assert!(removed_secret.is_some());
    if let Some(d) = removed_secret {
        assert_eq!(d.kind, ConfigDiffKind::Removed);
        assert_eq!(d.before_value.as_deref(), Some(REDACTED_VALUE));
        assert_eq!(d.after_value, None);
        assert!(d.redacted);
    }

    let removed_flag = diffs.iter().find(|d| d.key == "obsolete:flag");
    assert!(removed_flag.is_some());
    if let Some(d) = removed_flag {
        assert_eq!(d.kind, ConfigDiffKind::Removed);
        assert_eq!(d.before_value.as_deref(), Some("true"));
        assert!(!d.redacted);
    }

    // Serialized diff JSON & Debug output MUST NEVER leak any secret value
    let diff_json = serde_json::to_string_pretty(&diffs).unwrap_or_default();
    let diff_dbg = format!("{diffs:?}");
    for secret in [
        "old-staging-password-123",
        "new-production-password-789",
        "removed-secret-token-456",
        "brand-new-secret-000",
    ] {
        assert!(!diff_json.contains(secret), "diff JSON leaked '{secret}'");
        assert!(!diff_dbg.contains(secret), "diff Debug leaked '{secret}'");
    }
}
