//! Layered, strongly-typed, secret-safe configuration engine for FORGE.
//!
//! `forge-config` sits in Layer 1 (`crates/`) of the FORGE dependency graph and
//! provides an idiomatic Rust equivalent of `Microsoft.Extensions.Configuration`:
//!
//! - Ordered source layering via [`ConfigBuilder`] (later sources override earlier
//!   ones): in-memory maps, JSON strings, JSON files, and prefixed environment
//!   variables (both live process env and deterministic test iterators).
//! - Case-insensitive hierarchical key lookup (`:` separator) and scoped sections
//!   via [`ConfigRoot`].
//! - Strongly-typed deserialization via [`ConfigRoot::bind`] and
//!   [`ConfigRoot::bind_section`] returning structured [`ForgeError`] values under
//!   [`ErrorDomain::Foundation`].
//! - Secret-safe diagnostics via [`ConfigRoot::redacted_summary`] and redacted
//!   [`core::fmt::Debug`] formatting.
//!
//! # Examples
//!
//! ```
//! use forge_config::ConfigBuilder;
//! use serde::Deserialize;
//!
//! #[derive(Debug, Deserialize, PartialEq, Eq)]
//! struct ServiceSettings {
//!     name: String,
//!     port: u16,
//! }
//!
//! let config = ConfigBuilder::new()
//!     .add_memory([("service:name", "alpha"), ("service:port", "8080")])
//!     .add_json_str(r#"{"service": {"port": 9090}, "auth": {"api_key": "top-secret"}}"#)
//!     .add_env_iter("FORGE_", [("FORGE_SERVICE__NAME", "beta")])
//!     .build()?;
//!
//! let settings: ServiceSettings = config.bind_section("service")?;
//! assert_eq!(
//!     settings,
//!     ServiceSettings {
//!         name: "beta".to_owned(),
//!         port: 9090,
//!     }
//! );
//! assert_eq!(
//!     config.redacted_summary().get("auth:api_key").map(String::as_str),
//!     Some("[REDACTED]")
//! );
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod de;
/// Pure-safe `.env` parser with exact 1-based line diagnostics.
pub mod dotenv;
/// Thread-safe live-reloading options monitor (`OptionsMonitor<T>`).
pub mod options;
/// Layered configuration profiles, secret-key redaction, and secret-safe diffs.
pub mod profile;
/// Declarative configuration schema validator with secret-safe multi-error reporting.
pub mod schema;

use core::fmt;
use core::str::FromStr;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::de::{ConfigNode, deserialize_node};
pub use crate::dotenv::{DotEnvError, ERR_CONFIG_DOTENV_PARSE, parse_dotenv};
pub use crate::options::{ERR_OPTIONS_VALIDATION, OptionsMonitor, OptionsSubscription};
pub use crate::profile::{
    ConfigDiffEntry, ConfigDiffKind, ConfigProfile, DEFAULT_SECRET_PATTERNS, LAYER_DEFAULT,
    LAYER_ENV, LAYER_OVERRIDE, LAYER_PROFILE, LayeredConfig, RedactedEntry, RedactedSnapshot,
    SecretKeyPolicy, diff_layers,
};
pub use crate::schema::{
    ConfigFieldRule, ConfigSchema, ConfigValidationError, ERR_CONFIG_SCHEMA_VALIDATION,
};

/// Replacement string used for redacted sensitive configuration values.
pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Error code for invalid or unreadable configuration sources.
pub const ERR_CONFIG_SOURCE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 100);
/// Error code for a missing required configuration key.
pub const ERR_CONFIG_MISSING_KEY: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 101);
/// Error code for a value that failed typed parsing.
pub const ERR_CONFIG_PARSE_VALUE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 102);
/// Error code for typed struct deserialization (`bind` / `bind_section`) failures.
pub const ERR_CONFIG_BIND_FAILED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 103);

const SENSITIVE_KEY_TOKENS: [&str; 4] = ["secret", "password", "token", "key"];

/// Returns `true` if `key` contains any sensitive marker (`secret`, `password`,
/// `token`, or `key`), matched ASCII case-insensitively.
pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_TOKENS
        .iter()
        .any(|marker| lower.contains(marker))
}

#[derive(Debug, Clone)]
enum ConfigSource {
    Memory(Vec<(String, String)>),
    JsonStr(String),
    JsonFile(PathBuf),
    EnvProcess {
        prefix: String,
    },
    EnvIter {
        prefix: String,
        vars: Vec<(String, String)>,
    },
}

#[derive(Clone, PartialEq, Eq)]
struct ConfigEntry {
    canonical_key: String,
    value: String,
}

/// Ordered builder for constructing a layered [`ConfigRoot`].
///
/// Sources added later take precedence over sources added earlier.
#[derive(Debug, Clone, Default)]
pub struct ConfigBuilder {
    sources: Vec<ConfigSource>,
}

impl ConfigBuilder {
    /// Creates an empty [`ConfigBuilder`] with no sources.
    pub const fn new() -> Self {
        Self {
            sources: Vec::new(),
        }
    }

    /// Adds an in-memory sequence of `(key, value)` pairs.
    #[must_use]
    pub fn add_memory<I, K, V>(mut self, pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let collected = pairs
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        self.sources.push(ConfigSource::Memory(collected));
        self
    }

    /// Adds a single in-memory `(key, value)` entry.
    #[must_use]
    pub fn add_memory_pair(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.sources
            .push(ConfigSource::Memory(vec![(key.into(), value.into())]));
        self
    }

    /// Adds a JSON object string whose nested objects are flattened with `:` separators.
    #[must_use]
    pub fn add_json_str(mut self, json: impl Into<String>) -> Self {
        self.sources.push(ConfigSource::JsonStr(json.into()));
        self
    }

    /// Adds a JSON file path to read and flatten when [`Self::build`] is called.
    #[must_use]
    pub fn add_json_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.sources.push(ConfigSource::JsonFile(path.into()));
        self
    }

    /// Adds process environment variables matching `prefix` (ASCII case-insensitive),
    /// converting double underscores (`__`) to hierarchical `:` separators.
    #[must_use]
    pub fn add_env_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.sources.push(ConfigSource::EnvProcess {
            prefix: prefix.into(),
        });
        self
    }

    /// Adds environment-style `(key, value)` pairs matching `prefix` without reading
    /// or mutating global process environment variables.
    ///
    /// Double underscores (`__`) after the prefix are converted to `:` nesting.
    #[must_use]
    pub fn add_env_iter<I, K, V>(mut self, prefix: impl Into<String>, vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let collected = vars
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        self.sources.push(ConfigSource::EnvIter {
            prefix: prefix.into(),
            vars: collected,
        });
        self
    }

    /// Loads and merges all configured sources in registration order.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] under [`ErrorDomain::Foundation`] if a JSON file
    /// cannot be read, contains invalid JSON, or does not have a JSON object root.
    pub fn build(self) -> Result<ConfigRoot> {
        let mut entries: BTreeMap<String, ConfigEntry> = BTreeMap::new();

        for source in self.sources {
            match source {
                ConfigSource::Memory(pairs) => {
                    for (key, value) in pairs {
                        insert_entry(&mut entries, &key, value, true);
                    }
                }
                ConfigSource::JsonStr(raw) => {
                    apply_json_str(&mut entries, &raw, "inline JSON source")?;
                }
                ConfigSource::JsonFile(path) => {
                    let raw = fs::read_to_string(&path).map_err(|err| {
                        ForgeError::new(ERR_CONFIG_SOURCE, "failed to read JSON configuration file")
                            .with_context(path.display().to_string())
                            .with_source(err)
                    })?;
                    apply_json_str(&mut entries, &raw, &path.display().to_string())?;
                }
                ConfigSource::EnvProcess { prefix } => {
                    apply_env_vars(&mut entries, &prefix, std::env::vars());
                }
                ConfigSource::EnvIter { prefix, vars } => {
                    apply_env_vars(&mut entries, &prefix, vars);
                }
            }
        }

        Ok(ConfigRoot { entries })
    }
}

/// Immutable, layered configuration snapshot supporting case-insensitive lookups,
/// scoped sections, typed binding, and secret-safe summaries.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ConfigRoot {
    entries: BTreeMap<String, ConfigEntry>,
}

impl ConfigRoot {
    /// Returns the raw string value for `key` (ASCII case-insensitive), if present.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        let normalized = normalize_key(key);
        self.entries
            .get(&normalized)
            .map(|entry| entry.value.as_str())
    }

    /// Returns the raw string value for `key` or a structured [`ForgeError`] if absent.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CONFIG_MISSING_KEY`] (`ErrorDomain::Foundation`) when `key` is
    /// not present in the configuration.
    pub fn get_required_str(&self, key: &str) -> Result<&str> {
        self.get_str(key).ok_or_else(|| {
            ForgeError::new(
                ERR_CONFIG_MISSING_KEY,
                format!("required configuration key '{key}' is missing"),
            )
            .with_context(key)
        })
    }

    /// Parses the value at `key` using [`FromStr`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CONFIG_MISSING_KEY`] if `key` is absent or
    /// [`ERR_CONFIG_PARSE_VALUE`] if parsing into `T` fails.
    pub fn get_parsed<T>(&self, key: &str) -> Result<T>
    where
        T: FromStr,
        T::Err: fmt::Display,
    {
        let raw = self.get_required_str(key)?;
        raw.trim().parse::<T>().map_err(|err| {
            ForgeError::new(
                ERR_CONFIG_PARSE_VALUE,
                format!(
                    "failed to parse configuration key '{key}' as {}: {err}",
                    core::any::type_name::<T>()
                ),
            )
            .with_context(key)
        })
    }

    /// Returns a scoped [`ConfigRoot`] containing all keys under `prefix` with the
    /// `prefix:` segment stripped.
    #[must_use]
    pub fn section(&self, prefix: &str) -> Self {
        let normalized_prefix = normalize_key(prefix);
        if normalized_prefix.is_empty() {
            return self.clone();
        }
        let lookup_prefix = format!("{normalized_prefix}:");
        let strip_len = lookup_prefix.len();

        let mut scoped = BTreeMap::new();
        for (norm_key, entry) in &self.entries {
            if let Some(sub_norm) = norm_key.strip_prefix(&lookup_prefix)
                && !sub_norm.is_empty()
            {
                let sub_canonical = entry
                    .canonical_key
                    .get(strip_len..)
                    .map_or_else(|| sub_norm.to_owned(), ToOwned::to_owned);
                scoped.insert(
                    sub_norm.to_owned(),
                    ConfigEntry {
                        canonical_key: sub_canonical,
                        value: entry.value.clone(),
                    },
                );
            }
        }
        Self { entries: scoped }
    }

    /// Deserializes the entire configuration into a strongly-typed Rust value `T`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CONFIG_BIND_FAILED`] (`ErrorDomain::Foundation`) when required
    /// keys are missing or values cannot be deserialized into `T`.
    pub fn bind<T: DeserializeOwned>(&self) -> Result<T> {
        let node = ConfigNode::from_entries(
            self.entries
                .values()
                .map(|entry| (entry.canonical_key.as_str(), entry.value.as_str())),
        );
        deserialize_node(node).map_err(|err| {
            ForgeError::new(
                ERR_CONFIG_BIND_FAILED,
                format!(
                    "failed to bind configuration into {}: {}",
                    core::any::type_name::<T>(),
                    err.into_message()
                ),
            )
        })
    }

    /// Deserializes the scoped configuration section `prefix` into `T`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CONFIG_BIND_FAILED`] (`ErrorDomain::Foundation`) when required
    /// keys in `prefix` are missing or values cannot be deserialized into `T`.
    pub fn bind_section<T: DeserializeOwned>(&self, prefix: &str) -> Result<T> {
        self.section(prefix).bind::<T>().map_err(|err| {
            ForgeError::new(
                ERR_CONFIG_BIND_FAILED,
                format!(
                    "failed to bind configuration section '{prefix}': {}",
                    err.message()
                ),
            )
            .with_context(prefix)
        })
    }

    /// Returns all canonical configuration keys in deterministic sorted order.
    pub fn keys(&self) -> Vec<&str> {
        let mut keys: Vec<&str> = self
            .entries
            .values()
            .map(|entry| entry.canonical_key.as_str())
            .collect();
        keys.sort_unstable();
        keys
    }

    /// Returns the number of flattened configuration keys.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the configuration contains no keys.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns a sorted diagnostic map of all keys with sensitive values redacted
    /// as [`REDACTED_VALUE`] whenever the key contains `secret`, `password`,
    /// `token`, or `key`.
    pub fn redacted_summary(&self) -> BTreeMap<String, String> {
        self.entries
            .values()
            .map(|entry| {
                let value = if is_sensitive_key(&entry.canonical_key) {
                    REDACTED_VALUE.to_owned()
                } else {
                    entry.value.clone()
                };
                (entry.canonical_key.clone(), value)
            })
            .collect()
    }
}

impl fmt::Debug for ConfigRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigRoot")
            .field("entries", &self.redacted_summary())
            .finish()
    }
}

pub(crate) fn normalize_key(key: &str) -> String {
    key.trim()
        .trim_matches(':')
        .split(':')
        .filter(|segment| !segment.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join(":")
}

pub(crate) fn clean_canonical_key(key: &str) -> String {
    key.trim()
        .trim_matches(':')
        .split(':')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join(":")
}

fn insert_entry(
    entries: &mut BTreeMap<String, ConfigEntry>,
    raw_key: &str,
    value: String,
    preserve_case: bool,
) {
    let normalized = normalize_key(raw_key);
    if normalized.is_empty() {
        return;
    }

    if let Some(existing) = entries.get_mut(&normalized) {
        if preserve_case {
            existing.canonical_key = clean_canonical_key(raw_key);
        }
        existing.value = value;
    } else {
        let canonical_key = if preserve_case {
            clean_canonical_key(raw_key)
        } else {
            normalized.clone()
        };
        entries.insert(
            normalized,
            ConfigEntry {
                canonical_key,
                value,
            },
        );
    }
}

fn remove_subtree(entries: &mut BTreeMap<String, ConfigEntry>, raw_key: &str) {
    let normalized = normalize_key(raw_key);
    if normalized.is_empty() {
        return;
    }
    let prefix = format!("{normalized}:");
    entries.retain(|k, _| k != &normalized && !k.starts_with(&prefix));
}

fn apply_json_str(
    entries: &mut BTreeMap<String, ConfigEntry>,
    raw_json: &str,
    source_label: &str,
) -> Result<()> {
    let parsed: Value = serde_json::from_str(raw_json).map_err(|err| {
        ForgeError::new(ERR_CONFIG_SOURCE, "failed to parse JSON configuration")
            .with_context(source_label)
            .with_source(err)
    })?;

    let Value::Object(map) = parsed else {
        return Err(ForgeError::new(
            ERR_CONFIG_SOURCE,
            "JSON configuration root must be a JSON object",
        )
        .with_context(source_label));
    };

    for (key, value) in map {
        flatten_json_value(entries, &key, value);
    }
    Ok(())
}

fn flatten_json_value(entries: &mut BTreeMap<String, ConfigEntry>, path: &str, value: Value) {
    match value {
        Value::Null => remove_subtree(entries, path),
        Value::Bool(flag) => insert_entry(entries, path, flag.to_string(), true),
        Value::Number(num) => insert_entry(entries, path, num.to_string(), true),
        Value::String(text) => insert_entry(entries, path, text, true),
        Value::Array(items) => {
            remove_subtree(entries, path);
            for (idx, item) in items.into_iter().enumerate() {
                let child_path = format!("{path}:{idx}");
                flatten_json_value(entries, &child_path, item);
            }
        }
        Value::Object(map) => {
            for (child_key, child_val) in map {
                let child_path = format!("{path}:{child_key}");
                flatten_json_value(entries, &child_path, child_val);
            }
        }
    }
}

fn apply_env_vars<I>(entries: &mut BTreeMap<String, ConfigEntry>, prefix: &str, vars: I)
where
    I: IntoIterator<Item = (String, String)>,
{
    for (key, value) in vars {
        let Some(head) = key.get(..prefix.len()) else {
            continue;
        };
        if !head.eq_ignore_ascii_case(prefix) {
            continue;
        }
        let remainder = &key[prefix.len()..];
        if remainder.is_empty() {
            continue;
        }
        let hierarchical = remainder.replace("__", ":");
        insert_entry(entries, &hierarchical, value, false);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde::Deserialize;

    use super::*;

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct NestedDbConfig {
        host: String,
        port: u16,
        use_tls: bool,
        #[serde(default)]
        pool_size: Option<u32>,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct AppConfig {
        app_name: String,
        database: NestedDbConfig,
        tags: Vec<String>,
    }

    #[test]
    fn layered_sources_respect_override_order_and_env_nesting() -> Result<()> {
        let config = ConfigBuilder::new()
            .add_memory([
                ("app_name", "from-memory"),
                ("database:host", "127.0.0.1"),
                ("database:port", "5432"),
                ("database:use_tls", "false"),
            ])
            .add_json_str(
                r#"{
                    "app_name": "from-json",
                    "database": {
                        "port": 6432,
                        "use_tls": true
                    },
                    "tags": ["windows", "native"]
                }"#,
            )
            .add_env_iter(
                "FORGE_",
                [
                    ("FORGE_APP_NAME", "from-env"),
                    ("FORGE_DATABASE__HOST", "db.internal"),
                    ("FORGE_DATABASE__POOL_SIZE", "16"),
                    ("UNRELATED_VAR", "ignored"),
                ],
            )
            .build()?;

        assert_eq!(config.get_str("app_name"), Some("from-env"));
        assert_eq!(config.get_str("APP_NAME"), Some("from-env"));
        assert_eq!(config.get_required_str("database:host")?, "db.internal");
        assert_eq!(config.get_parsed::<u16>("database:port")?, 6432);
        assert!(config.get_parsed::<bool>("database:use_tls")?);
        assert_eq!(config.get_str("unrelated_var"), None);

        let bound: AppConfig = config.bind()?;
        assert_eq!(
            bound,
            AppConfig {
                app_name: "from-env".to_owned(),
                database: NestedDbConfig {
                    host: "db.internal".to_owned(),
                    port: 6432,
                    use_tls: true,
                    pool_size: Some(16),
                },
                tags: vec!["windows".to_owned(), "native".to_owned()],
            }
        );

        let db: NestedDbConfig = config.bind_section("database")?;
        assert_eq!(db.host, "db.internal");
        assert_eq!(db.port, 6432);
        Ok(())
    }

    #[test]
    fn json_file_source_loads_and_reports_missing_file_error() -> Result<()> {
        let temp_path = std::env::temp_dir().join(format!(
            "forge_config_test_{}_{}.json",
            std::process::id(),
            "valid"
        ));
        let write_result = fs::write(
            &temp_path,
            r#"{"service": {"workers": 4, "enabled": true}}"#,
        );
        assert!(write_result.is_ok());

        let config = ConfigBuilder::new().add_json_file(&temp_path).build()?;
        let _ = fs::remove_file(&temp_path);

        assert_eq!(config.get_parsed::<u32>("service:workers")?, 4);
        assert!(config.get_parsed::<bool>("service:enabled")?);

        let missing = ConfigBuilder::new()
            .add_json_file(Path::new("nonexistent_forge_config_999999.json"))
            .build();
        let err = missing.err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_CONFIG_SOURCE);
        }
        Ok(())
    }

    #[test]
    fn invalid_json_and_non_object_root_return_foundation_error() {
        let malformed = ConfigBuilder::new().add_json_str("{not valid json").build();
        let err = malformed.err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_CONFIG_SOURCE);
        }

        let array_root = ConfigBuilder::new().add_json_str("[1, 2, 3]").build();
        let err = array_root.err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_CONFIG_SOURCE);
        }
    }

    #[test]
    fn missing_and_invalid_typed_keys_return_structured_foundation_errors() -> Result<()> {
        let config = ConfigBuilder::new()
            .add_memory([
                ("database:host", "localhost"),
                ("database:port", "not-a-u16"),
            ])
            .build()?;

        let missing = config.get_required_str("database:missing").err();
        assert!(missing.is_some());
        if let Some(err) = missing {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_CONFIG_MISSING_KEY);
        }

        let bad_parse = config.get_parsed::<u16>("database:port").err();
        assert!(bad_parse.is_some());
        if let Some(err) = bad_parse {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_CONFIG_PARSE_VALUE);
        }

        let bad_bind = config.bind_section::<NestedDbConfig>("database").err();
        assert!(bad_bind.is_some());
        if let Some(err) = bad_bind {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_CONFIG_BIND_FAILED);
        }

        let missing_section = config.bind_section::<NestedDbConfig>("absent").err();
        assert!(missing_section.is_some());
        if let Some(err) = missing_section {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_CONFIG_BIND_FAILED);
        }
        Ok(())
    }

    #[test]
    fn redacted_summary_and_debug_mask_sensitive_keys() -> Result<()> {
        let config = ConfigBuilder::new()
            .add_memory([
                ("service:name", "forge-api"),
                ("auth:client_secret", "super-secret-value"),
                ("database:password", "hunter2"),
                ("oauth:access_token", "tok_live_12345"),
                ("telemetry:api_key", "key_98765"),
            ])
            .build()?;

        assert_eq!(
            config.keys(),
            vec![
                "auth:client_secret",
                "database:password",
                "oauth:access_token",
                "service:name",
                "telemetry:api_key",
            ]
        );

        let summary = config.redacted_summary();
        assert_eq!(
            summary.get("service:name").map(String::as_str),
            Some("forge-api")
        );
        assert_eq!(
            summary.get("auth:client_secret").map(String::as_str),
            Some(REDACTED_VALUE)
        );
        assert_eq!(
            summary.get("database:password").map(String::as_str),
            Some(REDACTED_VALUE)
        );
        assert_eq!(
            summary.get("oauth:access_token").map(String::as_str),
            Some(REDACTED_VALUE)
        );
        assert_eq!(
            summary.get("telemetry:api_key").map(String::as_str),
            Some(REDACTED_VALUE)
        );

        let debug_output = format!("{config:?}");
        assert!(!debug_output.contains("super-secret-value"));
        assert!(!debug_output.contains("hunter2"));
        assert!(!debug_output.contains("tok_live_12345"));
        assert!(!debug_output.contains("key_98765"));
        assert!(debug_output.contains("forge-api"));
        Ok(())
    }

    #[test]
    fn env_override_preserves_existing_mixed_case_json_key_for_serde() -> Result<()> {
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        #[serde(rename_all = "camelCase")]
        struct CamelConfig {
            service_name: String,
            max_retries: u32,
        }

        let config = ConfigBuilder::new()
            .add_json_str(r#"{"serviceName": "initial", "maxRetries": 3}"#)
            .add_env_iter(
                "APP_",
                [("APP_SERVICENAME", "overridden"), ("APP_MAXRETRIES", "7")],
            )
            .build()?;

        let bound: CamelConfig = config.bind()?;
        assert_eq!(
            bound,
            CamelConfig {
                service_name: "overridden".to_owned(),
                max_retries: 7,
            }
        );
        Ok(())
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    struct TestWorkerOptions {
        concurrency: u16,
        queue_name: String,
    }

    fn validate_worker_options(opts: &TestWorkerOptions) -> Result<()> {
        if opts.concurrency == 0 || opts.concurrency > 64 {
            return Err(ForgeError::new(
                ERR_OPTIONS_VALIDATION,
                format!("concurrency {} must be in 1..=64", opts.concurrency),
            )
            .with_context("worker:concurrency"));
        }
        if opts.queue_name.trim().is_empty() {
            return Err(
                ForgeError::new(ERR_OPTIONS_VALIDATION, "queue_name must not be empty")
                    .with_context("worker:queue_name"),
            );
        }
        Ok(())
    }

    #[test]
    fn options_monitor_validates_initial_and_preserves_snapshot_on_invalid_reload() -> Result<()> {
        let bad_init = OptionsMonitor::new(
            TestWorkerOptions {
                concurrency: 0,
                queue_name: "jobs".to_owned(),
            },
            validate_worker_options,
        );
        let init_err = bad_init.err();
        assert!(init_err.is_some());
        if let Some(err) = init_err {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_OPTIONS_VALIDATION);
        }

        let initial = TestWorkerOptions {
            concurrency: 4,
            queue_name: "jobs".to_owned(),
        };
        let monitor = OptionsMonitor::new(initial.clone(), validate_worker_options)?;
        assert_eq!(monitor.current(), initial);
        assert_eq!(monitor.generation(), 0);

        let updated = TestWorkerOptions {
            concurrency: 12,
            queue_name: "priority-jobs".to_owned(),
        };
        assert_eq!(monitor.reload(updated.clone())?, 1);
        assert_eq!(monitor.current_with_generation(), (updated.clone(), 1));

        // Invalid reload preserves last known-good snapshot and generation.
        let invalid_reload = monitor.reload(TestWorkerOptions {
            concurrency: 999,
            queue_name: "broken".to_owned(),
        });
        assert_eq!(
            invalid_reload.err().map(|e| e.code()),
            Some(ERR_OPTIONS_VALIDATION)
        );
        assert_eq!(monitor.current(), updated);
        assert_eq!(monitor.generation(), 1);
        Ok(())
    }

    #[test]
    fn options_monitor_notifies_and_unregisters_subscribers_cleanly() -> Result<()> {
        use std::sync::{Arc, Mutex};

        let monitor = OptionsMonitor::new(
            TestWorkerOptions {
                concurrency: 4,
                queue_name: "jobs".to_owned(),
            },
            validate_worker_options,
        )?;

        let first_log: Arc<Mutex<Vec<(u16, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let second_log: Arc<Mutex<Vec<(u16, u64)>>> = Arc::new(Mutex::new(Vec::new()));

        let first_capture = Arc::clone(&first_log);
        let monitor_inside_cb = monitor.clone();
        let first_sub = monitor.on_change(move |opts, generation| {
            // Calling `current()` inside a subscriber must not deadlock.
            assert_eq!(monitor_inside_cb.current(), *opts);
            first_capture
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((opts.concurrency, generation));
        });

        let second_capture = Arc::clone(&second_log);
        let second_sub = monitor.on_change(move |opts, generation| {
            second_capture
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((opts.concurrency, generation));
        });

        assert_eq!(monitor.subscriber_count(), 2);
        assert!(first_sub.is_active());
        assert!(second_sub.is_active());

        assert_eq!(
            monitor.reload(TestWorkerOptions {
                concurrency: 12,
                queue_name: "priority-jobs".to_owned(),
            })?,
            1
        );

        // Explicit unsubscribe removes second_sub; drop removes first_sub.
        second_sub.unsubscribe();
        assert_eq!(monitor.subscriber_count(), 1);

        let config_v2 = ConfigBuilder::new()
            .add_memory([
                ("worker:concurrency", "16"),
                ("worker:queue_name", "batch-jobs"),
            ])
            .build()?;
        assert_eq!(monitor.reload_from_config_section(&config_v2, "worker")?, 2);
        assert_eq!(monitor.current().concurrency, 16);

        drop(first_sub);
        assert_eq!(monitor.subscriber_count(), 0);
        assert_eq!(
            monitor.reload(TestWorkerOptions {
                concurrency: 8,
                queue_name: "final-jobs".to_owned(),
            })?,
            3
        );

        assert_eq!(
            *first_log
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![(12, 1), (16, 2)]
        );
        assert_eq!(
            *second_log
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![(12, 1)]
        );
        Ok(())
    }

    #[test]
    fn options_monitor_concurrent_reads_and_reloads_are_atomic() -> Result<()> {
        let monitor = OptionsMonitor::new(1_u32, |value| {
            if *value == 0 {
                Err(ForgeError::new(ERR_OPTIONS_VALIDATION, "must be non-zero"))
            } else {
                Ok(())
            }
        })?;

        let writer = monitor.clone();
        let reader = monitor.clone();

        let write_handle = std::thread::spawn(move || {
            for next in 2_u32..=50 {
                let _ = writer.reload(next);
            }
        });

        let read_handle = std::thread::spawn(move || {
            let mut last_gen = 0_u64;
            for _ in 0..200 {
                let (val, generation) = reader.current_with_generation();
                assert!(val >= 1);
                assert!(generation >= last_gen);
                last_gen = generation;
            }
        });

        assert!(write_handle.join().is_ok());
        assert!(read_handle.join().is_ok());
        assert_eq!(monitor.current(), 50);
        assert_eq!(monitor.generation(), 49);
        Ok(())
    }
}
