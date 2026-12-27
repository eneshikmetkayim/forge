//! Layered configuration profiles, configurable secret-key classification,
//! redacted diagnostic snapshots, and secret-safe layer diff inspection.
//!
//! [`LayeredConfig`] stacks four canonical configuration layers in ascending
//! precedence order:
//!
//! 1. `"default"` ([`LAYER_DEFAULT`])
//! 2. `"profile"` ([`LAYER_PROFILE`], bound to the active [`ConfigProfile`])
//! 3. `"env"` ([`LAYER_ENV`])
//! 4. `"override"` ([`LAYER_OVERRIDE`])
//!
//! Every effective key records its winning `source_layer` provenance, and both
//! [`RedactedSnapshot`] and [`diff_layers`] automatically replace classified
//! secret values with [`REDACTED_VALUE`] (`"[REDACTED]"`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::{
    ConfigBuilder, ConfigRoot, ERR_CONFIG_SOURCE, REDACTED_VALUE, clean_canonical_key,
    normalize_key,
};

/// Canonical name for the lowest-precedence base defaults layer.
pub const LAYER_DEFAULT: &str = "default";

/// Canonical name for the active profile layer.
pub const LAYER_PROFILE: &str = "profile";

/// Canonical name for the environment variables layer.
pub const LAYER_ENV: &str = "env";

/// Canonical name for the highest-precedence runtime override layer.
pub const LAYER_OVERRIDE: &str = "override";

/// Default ASCII case-insensitive substring patterns identifying secret keys.
pub const DEFAULT_SECRET_PATTERNS: [&str; 8] = [
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "credential",
];

/// Runtime environment profile controlling which `"profile"` layer is active.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub enum ConfigProfile {
    /// Local developer workstation profile (`"development"`).
    #[default]
    Development,
    /// Pre-production integration/staging profile (`"staging"`).
    Staging,
    /// Production deployment profile (`"production"`).
    Production,
    /// Custom named deployment profile (e.g. `"canary"`, `"eu-west-1"`).
    Custom(String),
}

impl ConfigProfile {
    /// Returns the canonical profile name string.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Development => "development",
            Self::Staging => "staging",
            Self::Production => "production",
            Self::Custom(name) => name.as_str(),
        }
    }

    /// Parses a profile name case-insensitively (`dev`/`development`,
    /// `stage`/`staging`, `prod`/`production`, or `Custom`).
    pub fn parse(name: &str) -> Self {
        let trimmed = name.trim();
        if trimmed.eq_ignore_ascii_case("dev") || trimmed.eq_ignore_ascii_case("development") {
            Self::Development
        } else if trimmed.eq_ignore_ascii_case("stage") || trimmed.eq_ignore_ascii_case("staging") {
            Self::Staging
        } else if trimmed.eq_ignore_ascii_case("prod") || trimmed.eq_ignore_ascii_case("production")
        {
            Self::Production
        } else {
            Self::Custom(trimmed.to_owned())
        }
    }
}

impl fmt::Display for ConfigProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classification policy determining which configuration keys contain secret
/// values that must be masked as [`REDACTED_VALUE`] (`"[REDACTED]"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretKeyPolicy {
    patterns: Vec<String>,
    explicit_keys: BTreeSet<String>,
}

impl Default for SecretKeyPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretKeyPolicy {
    /// Creates a [`SecretKeyPolicy`] initialized with [`DEFAULT_SECRET_PATTERNS`]
    /// (`secret`, `password`, `passwd`, `token`, `api_key`, `apikey`, `private_key`,
    /// `credential`).
    pub fn new() -> Self {
        Self {
            patterns: DEFAULT_SECRET_PATTERNS
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
            explicit_keys: BTreeSet::new(),
        }
    }

    /// Registers an additional ASCII case-insensitive substring pattern.
    #[must_use]
    pub fn with_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.add_pattern(pattern);
        self
    }

    /// Registers an additional ASCII case-insensitive substring pattern in place.
    pub fn add_pattern(&mut self, pattern: impl Into<String>) {
        let lowered = pattern.into().trim().to_ascii_lowercase();
        if !lowered.is_empty() && !self.patterns.contains(&lowered) {
            self.patterns.push(lowered);
        }
    }

    /// Explicitly marks a specific hierarchical configuration key as secret
    /// (case-insensitive, `:`-delimited).
    #[must_use]
    pub fn with_secret_key(mut self, key: impl Into<String>) -> Self {
        self.register_secret_key(&key.into());
        self
    }

    /// Explicitly marks a specific hierarchical configuration key as secret in place.
    pub fn register_secret_key(&mut self, key: &str) {
        let normalized = normalize_key(key);
        if !normalized.is_empty() {
            self.explicit_keys.insert(normalized);
        }
    }

    /// Returns the configured lowercase substring patterns.
    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    /// Returns `true` if `key` matches any configured pattern or explicit secret key.
    pub fn is_secret(&self, key: &str) -> bool {
        let normalized = normalize_key(key);
        if normalized.is_empty() {
            return false;
        }
        if self.explicit_keys.contains(&normalized) {
            return true;
        }
        self.patterns
            .iter()
            .any(|pattern| normalized.contains(pattern.as_str()))
    }
}

#[derive(Clone, PartialEq, Eq)]
struct LayerValue {
    canonical_key: String,
    value: String,
    preserve_case: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct EffectiveEntry {
    canonical_key: String,
    value: String,
    source_layer: String,
}

/// Single entry inside a [`RedactedSnapshot`] with source-layer provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedEntry {
    /// Canonical hierarchical configuration key.
    pub key: String,
    /// Value if non-secret, or `"[REDACTED]"` when classified as secret.
    pub value: String,
    /// Name of the winning layer (`"default"`, `"profile"`, `"env"`, or `"override"`).
    pub source_layer: String,
    /// `true` when this key's value was replaced with `"[REDACTED]"`.
    pub redacted: bool,
}

/// Secret-safe diagnostic snapshot of a [`LayeredConfig`] including active
/// profile and per-key provenance layer names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedSnapshot {
    profile: ConfigProfile,
    entries: BTreeMap<String, RedactedEntry>,
}

impl RedactedSnapshot {
    /// Returns the active [`ConfigProfile`] captured by this snapshot.
    pub const fn active_profile(&self) -> &ConfigProfile {
        &self.profile
    }

    /// Returns all entries in deterministic sorted key order.
    pub const fn entries(&self) -> &BTreeMap<String, RedactedEntry> {
        &self.entries
    }

    /// Looks up a single [`RedactedEntry`] by key (ASCII case-insensitive).
    pub fn get(&self, key: &str) -> Option<&RedactedEntry> {
        let target = normalize_key(key);
        self.entries
            .values()
            .find(|entry| normalize_key(&entry.key) == target)
    }

    /// Returns a sorted `BTreeMap<key, value>` where every secret key's value
    /// is replaced with `"[REDACTED]"`.
    pub fn to_redacted_map(&self) -> BTreeMap<String, String> {
        self.entries
            .iter()
            .map(|(k, entry)| (k.clone(), entry.value.clone()))
            .collect()
    }

    /// Serializes this redacted snapshot (including `profile` and per-key
    /// `source_layer` provenance) as pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CONFIG_SOURCE`] if JSON serialization fails.
    pub fn to_redacted_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|err| {
            ForgeError::new(
                ERR_CONFIG_SOURCE,
                "failed to serialize redacted configuration snapshot to JSON",
            )
            .with_source(err)
        })
    }
}

/// Kind of change reported by [`diff_layers`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfigDiffKind {
    /// Key was absent in `before` and is present in `after`.
    Added,
    /// Key is present in both, with a changed value and/or winning provenance layer.
    Modified,
    /// Key was present in `before` and is absent in `after`.
    Removed,
}

/// Secret-safe configuration diff entry produced by [`diff_layers`].
///
/// For secret keys, `before_value` and `after_value` are always masked as
/// `Some("[REDACTED]")` while still accurately reporting [`ConfigDiffKind`] and
/// layer provenance changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiffEntry {
    /// Canonical configuration key.
    pub key: String,
    /// Classification of the change (`Added`, `Modified`, or `Removed`).
    pub kind: ConfigDiffKind,
    /// Previous value (`"[REDACTED]"` if secret), or `None` for `Added`.
    pub before_value: Option<String>,
    /// New value (`"[REDACTED]"` if secret), or `None` for `Removed`.
    pub after_value: Option<String>,
    /// Previous winning layer name, or `None` for `Added`.
    pub before_layer: Option<String>,
    /// New winning layer name, or `None` for `Removed`.
    pub after_layer: Option<String>,
    /// `true` if the key is classified as secret by either side's policy.
    pub redacted: bool,
}

/// Layered configuration container supporting named precedence layers
/// (`default` → `profile` → `env` → `override`), profile switching, provenance
/// tracking, secret redaction, and secret-safe diffs.
#[derive(Clone)]
pub struct LayeredConfig {
    active_profile: ConfigProfile,
    secret_policy: SecretKeyPolicy,
    default_layer: BTreeMap<String, LayerValue>,
    profile_layers: BTreeMap<ConfigProfile, BTreeMap<String, LayerValue>>,
    env_layer: BTreeMap<String, LayerValue>,
    override_layer: BTreeMap<String, LayerValue>,
    effective: BTreeMap<String, EffectiveEntry>,
}

impl Default for LayeredConfig {
    fn default() -> Self {
        Self::new(ConfigProfile::Development)
    }
}

impl LayeredConfig {
    /// Creates an empty [`LayeredConfig`] with the given initial `active_profile`
    /// and default [`SecretKeyPolicy`].
    pub fn new(active_profile: ConfigProfile) -> Self {
        Self {
            active_profile,
            secret_policy: SecretKeyPolicy::default(),
            default_layer: BTreeMap::new(),
            profile_layers: BTreeMap::new(),
            env_layer: BTreeMap::new(),
            override_layer: BTreeMap::new(),
            effective: BTreeMap::new(),
        }
    }

    /// Replaces the [`SecretKeyPolicy`] used for redaction in snapshots, debug
    /// output, and diffs.
    #[must_use]
    pub fn with_secret_policy(mut self, policy: SecretKeyPolicy) -> Self {
        self.secret_policy = policy;
        self
    }

    /// Returns a reference to the active [`SecretKeyPolicy`].
    pub const fn secret_policy(&self) -> &SecretKeyPolicy {
        &self.secret_policy
    }

    /// Returns a mutable reference to the active [`SecretKeyPolicy`].
    pub const fn secret_policy_mut(&mut self) -> &mut SecretKeyPolicy {
        &mut self.secret_policy
    }

    /// Returns the currently active [`ConfigProfile`].
    pub const fn active_profile(&self) -> &ConfigProfile {
        &self.active_profile
    }

    /// Switches the active [`ConfigProfile`] in place and recomputes effective
    /// values and provenance layers immediately.
    pub fn switch_profile(&mut self, profile: ConfigProfile) {
        self.active_profile = profile;
        self.rebuild_effective();
    }

    /// Returns a copy of this [`LayeredConfig`] with `profile` set as active.
    #[must_use]
    pub fn with_active_profile(mut self, profile: ConfigProfile) -> Self {
        self.switch_profile(profile);
        self
    }

    /// Populates or replaces the `"default"` base layer (builder style).
    #[must_use]
    pub fn with_default_layer<I, K, V>(mut self, pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.set_default_layer(pairs);
        self
    }

    /// Populates or replaces the `"default"` base layer in place.
    pub fn set_default_layer<I, K, V>(&mut self, pairs: I)
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.default_layer = collect_layer_pairs(pairs, true);
        self.rebuild_effective();
    }

    /// Populates or replaces the `"profile"` layer for a specific `profile`
    /// (builder style).
    #[must_use]
    pub fn with_profile_layer<I, K, V>(mut self, profile: ConfigProfile, pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.set_profile_layer(profile, pairs);
        self
    }

    /// Populates or replaces the `"profile"` layer for a specific `profile` in place.
    pub fn set_profile_layer<I, K, V>(&mut self, profile: ConfigProfile, pairs: I)
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.profile_layers
            .insert(profile, collect_layer_pairs(pairs, true));
        self.rebuild_effective();
    }

    /// Populates or replaces the `"env"` layer from direct `(key, value)` pairs
    /// (builder style).
    #[must_use]
    pub fn with_env_layer<I, K, V>(mut self, pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.set_env_layer(pairs);
        self
    }

    /// Populates or replaces the `"env"` layer from direct `(key, value)` pairs in place.
    pub fn set_env_layer<I, K, V>(&mut self, pairs: I)
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.env_layer = collect_layer_pairs(pairs, false);
        self.rebuild_effective();
    }

    /// Populates or replaces the `"env"` layer from prefixed environment variables
    /// (ASCII case-insensitive prefix, converting `__` to `:`).
    #[must_use]
    pub fn with_env_prefix_iter<I, K, V>(mut self, prefix: &str, vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.set_env_prefix_iter(prefix, vars);
        self
    }

    /// Populates or replaces the `"env"` layer from prefixed environment variables
    /// in place (ASCII case-insensitive prefix, converting `__` to `:`).
    pub fn set_env_prefix_iter<I, K, V>(&mut self, prefix: &str, vars: I)
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut collected = BTreeMap::new();
        for (raw_k, raw_v) in vars {
            let key = raw_k.into();
            let value = raw_v.into();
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
            let normalized = normalize_key(&hierarchical);
            if !normalized.is_empty() {
                collected.insert(
                    normalized.clone(),
                    LayerValue {
                        canonical_key: normalized,
                        value,
                        preserve_case: false,
                    },
                );
            }
        }
        self.env_layer = collected;
        self.rebuild_effective();
    }

    /// Populates or replaces the highest-precedence `"override"` layer (builder style).
    #[must_use]
    pub fn with_override_layer<I, K, V>(mut self, pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.set_override_layer(pairs);
        self
    }

    /// Populates or replaces the highest-precedence `"override"` layer in place.
    pub fn set_override_layer<I, K, V>(&mut self, pairs: I)
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.override_layer = collect_layer_pairs(pairs, true);
        self.rebuild_effective();
    }

    /// Returns the effective value for `key` (ASCII case-insensitive), if present.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        let normalized = normalize_key(key);
        self.effective
            .get(&normalized)
            .map(|entry| entry.value.as_str())
    }

    /// Returns the winning provenance layer name (`"default"`, `"profile"`,
    /// `"env"`, or `"override"`) for `key`, if present.
    pub fn provenance(&self, key: &str) -> Option<&str> {
        let normalized = normalize_key(key);
        self.effective
            .get(&normalized)
            .map(|entry| entry.source_layer.as_str())
    }

    /// Returns the number of effective configuration keys.
    pub fn len(&self) -> usize {
        self.effective.len()
    }

    /// Returns `true` if there are no effective configuration keys.
    pub fn is_empty(&self) -> bool {
        self.effective.is_empty()
    }

    /// Builds a [`ConfigRoot`] from the resolved effective key-value pairs for
    /// strongly-typed `bind` / `bind_section` deserialization.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CONFIG_SOURCE`] if building the underlying [`ConfigRoot`] fails.
    pub fn to_config_root(&self) -> Result<ConfigRoot> {
        let pairs = self
            .effective
            .values()
            .map(|entry| (entry.canonical_key.clone(), entry.value.clone()));
        ConfigBuilder::new().add_memory(pairs).build()
    }

    /// Produces a [`RedactedSnapshot`] where every secret key's value is replaced
    /// with `"[REDACTED]"` while preserving exact non-secret values and provenance
    /// layer names.
    pub fn redacted_snapshot(&self) -> RedactedSnapshot {
        let mut entries = BTreeMap::new();
        for entry in self.effective.values() {
            let is_secret = self.secret_policy.is_secret(&entry.canonical_key);
            let value = if is_secret {
                REDACTED_VALUE.to_owned()
            } else {
                entry.value.clone()
            };
            entries.insert(
                entry.canonical_key.clone(),
                RedactedEntry {
                    key: entry.canonical_key.clone(),
                    value,
                    source_layer: entry.source_layer.clone(),
                    redacted: is_secret,
                },
            );
        }
        RedactedSnapshot {
            profile: self.active_profile.clone(),
            entries,
        }
    }

    /// Computes a secret-redacted diff from `self` (`before`) to `after`.
    pub fn diff(&self, after: &Self) -> Vec<ConfigDiffEntry> {
        diff_layers(self, after)
    }

    fn rebuild_effective(&mut self) {
        let mut resolved: BTreeMap<String, EffectiveEntry> = BTreeMap::new();
        apply_layer(&mut resolved, &self.default_layer, LAYER_DEFAULT);
        if let Some(profile_map) = self.profile_layers.get(&self.active_profile) {
            apply_layer(&mut resolved, profile_map, LAYER_PROFILE);
        }
        apply_layer(&mut resolved, &self.env_layer, LAYER_ENV);
        apply_layer(&mut resolved, &self.override_layer, LAYER_OVERRIDE);
        self.effective = resolved;
    }
}

impl fmt::Debug for LayeredConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LayeredConfig")
            .field("active_profile", &self.active_profile)
            .field("snapshot", &self.redacted_snapshot())
            .finish_non_exhaustive()
    }
}

/// Computes a deterministic, secret-redacted list of [`ConfigDiffEntry`] changes
/// between `before` and `after`.
///
/// Any key classified as secret by **either** `before`'s or `after`'s
/// [`SecretKeyPolicy`] has both `before_value` and `after_value` masked as
/// `"[REDACTED]"`, while still accurately detecting value rotations and
/// provenance layer changes.
pub fn diff_layers(before: &LayeredConfig, after: &LayeredConfig) -> Vec<ConfigDiffEntry> {
    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    for key in before.effective.keys() {
        all_keys.insert(key.as_str());
    }
    for key in after.effective.keys() {
        all_keys.insert(key.as_str());
    }

    let mut diffs = Vec::new();
    for norm_key in all_keys {
        let b = before.effective.get(norm_key);
        let a = after.effective.get(norm_key);

        let canonical_key = a
            .map(|e| e.canonical_key.as_str())
            .or_else(|| b.map(|e| e.canonical_key.as_str()))
            .unwrap_or(norm_key);
        let is_secret = before.secret_policy.is_secret(canonical_key)
            || after.secret_policy.is_secret(canonical_key);

        match (b, a) {
            (None, Some(after_entry)) => {
                diffs.push(ConfigDiffEntry {
                    key: after_entry.canonical_key.clone(),
                    kind: ConfigDiffKind::Added,
                    before_value: None,
                    after_value: Some(mask_if_secret(&after_entry.value, is_secret)),
                    before_layer: None,
                    after_layer: Some(after_entry.source_layer.clone()),
                    redacted: is_secret,
                });
            }
            (Some(before_entry), None) => {
                diffs.push(ConfigDiffEntry {
                    key: before_entry.canonical_key.clone(),
                    kind: ConfigDiffKind::Removed,
                    before_value: Some(mask_if_secret(&before_entry.value, is_secret)),
                    after_value: None,
                    before_layer: Some(before_entry.source_layer.clone()),
                    after_layer: None,
                    redacted: is_secret,
                });
            }
            (Some(before_entry), Some(after_entry)) => {
                if before_entry.value != after_entry.value
                    || before_entry.source_layer != after_entry.source_layer
                {
                    diffs.push(ConfigDiffEntry {
                        key: after_entry.canonical_key.clone(),
                        kind: ConfigDiffKind::Modified,
                        before_value: Some(mask_if_secret(&before_entry.value, is_secret)),
                        after_value: Some(mask_if_secret(&after_entry.value, is_secret)),
                        before_layer: Some(before_entry.source_layer.clone()),
                        after_layer: Some(after_entry.source_layer.clone()),
                        redacted: is_secret,
                    });
                }
            }
            (None, None) => {}
        }
    }

    diffs.sort_by(|lhs, rhs| lhs.key.cmp(&rhs.key));
    diffs
}

fn mask_if_secret(value: &str, is_secret: bool) -> String {
    if is_secret {
        REDACTED_VALUE.to_owned()
    } else {
        value.to_owned()
    }
}

fn collect_layer_pairs<I, K, V>(pairs: I, preserve_case: bool) -> BTreeMap<String, LayerValue>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    let mut map = BTreeMap::new();
    for (raw_k, raw_v) in pairs {
        let key_str = raw_k.into();
        let normalized = normalize_key(&key_str);
        if normalized.is_empty() {
            continue;
        }
        let canonical_key = if preserve_case {
            clean_canonical_key(&key_str)
        } else {
            normalized.clone()
        };
        map.insert(
            normalized,
            LayerValue {
                canonical_key,
                value: raw_v.into(),
                preserve_case,
            },
        );
    }
    map
}

fn apply_layer(
    target: &mut BTreeMap<String, EffectiveEntry>,
    layer: &BTreeMap<String, LayerValue>,
    layer_name: &str,
) {
    for (norm_key, item) in layer {
        if let Some(existing) = target.get_mut(norm_key) {
            if item.preserve_case {
                existing.canonical_key.clone_from(&item.canonical_key);
            }
            existing.value.clone_from(&item.value);
            layer_name.clone_into(&mut existing.source_layer);
        } else {
            target.insert(
                norm_key.clone(),
                EffectiveEntry {
                    canonical_key: item.canonical_key.clone(),
                    value: item.value.clone(),
                    source_layer: layer_name.to_owned(),
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_parsing_and_display_round_trip() {
        assert_eq!(ConfigProfile::parse("dev"), ConfigProfile::Development);
        assert_eq!(
            ConfigProfile::parse("Development"),
            ConfigProfile::Development
        );
        assert_eq!(ConfigProfile::parse("stage"), ConfigProfile::Staging);
        assert_eq!(ConfigProfile::parse("PROD"), ConfigProfile::Production);
        assert_eq!(
            ConfigProfile::parse("canary-eu"),
            ConfigProfile::Custom("canary-eu".to_owned())
        );
        assert_eq!(ConfigProfile::Production.to_string(), "production");
        assert_eq!(
            ConfigProfile::Custom("canary-eu".to_owned()).to_string(),
            "canary-eu"
        );
    }

    #[test]
    fn secret_key_policy_matches_all_default_patterns_and_explicit_keys() {
        let policy = SecretKeyPolicy::new().with_secret_key("payments:webhook_signing_salt");
        for secret_key in [
            "auth:client_secret",
            "db:password",
            "db:PASSWD",
            "oauth:refresh_token",
            "billing:api_key",
            "billing:apiKey",
            "tls:private_key",
            "aws:credential_blob",
            "payments:webhook_signing_salt",
            "PAYMENTS:WEBHOOK_SIGNING_SALT",
        ] {
            assert!(
                policy.is_secret(secret_key),
                "expected '{secret_key}' to be classified as secret"
            );
        }
        assert!(!policy.is_secret("service:port"));
        assert!(!policy.is_secret("database:host"));
    }
}
