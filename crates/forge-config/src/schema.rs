//! Declarative configuration schema validator collecting all field errors in
//! a single pass without ever echoing secret values.

use core::fmt;
use std::collections::BTreeMap;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError};
use serde::{Deserialize, Serialize};

use crate::{ConfigRoot, LayeredConfig, REDACTED_VALUE, is_sensitive_key, normalize_key};

/// Error code for declarative [`ConfigSchema`] validation failures.
pub const ERR_CONFIG_SCHEMA_VALIDATION: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 105);

/// Single validation failure reported by [`ConfigSchema`].
///
/// For any field marked secret via [`ConfigFieldRule::secret`] (or matching
/// [`crate::is_sensitive_key`] when not explicitly marked non-secret),
/// [`Self::message`] never echoes the raw configuration value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigValidationError {
    /// Name of the configuration field that failed validation.
    pub field: String,
    /// Machine-readable rule identifier (`"required"`, `"non_empty"`,
    /// `"int_range"`, `"bool_flag"`, `"one_of"`, `"prefix"`).
    pub rule: String,
    /// Secret-safe human-readable explanation of the validation failure.
    pub message: String,
}

impl ConfigValidationError {
    /// Creates a new [`ConfigValidationError`].
    pub fn new(
        field: impl Into<String>,
        rule: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            field: field.into(),
            rule: rule.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}]: {}", self.field, self.rule, self.message)
    }
}

/// Declarative validation constraints for a single configuration field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigFieldRule {
    field: String,
    is_required: bool,
    require_non_empty: bool,
    int_bounds: Option<(i64, i64)>,
    require_bool: bool,
    allowed_values: Option<Vec<String>>,
    required_prefix: Option<String>,
    secret_override: Option<bool>,
}

impl ConfigFieldRule {
    /// Creates a new [`ConfigFieldRule`] targeting configuration key `field`.
    pub fn new(field: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            is_required: false,
            require_non_empty: false,
            int_bounds: None,
            require_bool: false,
            allowed_values: None,
            required_prefix: None,
            secret_override: None,
        }
    }

    /// Marks this field as required (missing key fails validation).
    #[must_use]
    pub const fn required(mut self) -> Self {
        self.is_required = true;
        self
    }

    /// Requires the field value (when present) to contain at least one
    /// non-whitespace character.
    #[must_use]
    pub const fn non_empty(mut self) -> Self {
        self.require_non_empty = true;
        self
    }

    /// Requires the field value (when present) to parse as a signed 64-bit
    /// integer within the inclusive range `[min, max]`.
    #[must_use]
    pub const fn int_range(mut self, min: i64, max: i64) -> Self {
        self.int_bounds = Some((min, max));
        self
    }

    /// Requires the field value (when present) to be a boolean flag
    /// (`"true"` or `"false"`, ASCII case-insensitive).
    #[must_use]
    pub const fn bool_flag(mut self) -> Self {
        self.require_bool = true;
        self
    }

    /// Requires the field value (when present) to match one of `allowed`.
    #[must_use]
    pub fn one_of(mut self, allowed: &[&str]) -> Self {
        self.allowed_values = Some(allowed.iter().map(|s| (*s).to_owned()).collect());
        self
    }

    /// Requires the field value (when present) to start with `expected_prefix`.
    #[must_use]
    pub fn prefix(mut self, expected_prefix: &str) -> Self {
        self.required_prefix = Some(expected_prefix.to_owned());
        self
    }

    /// Explicitly marks whether this field is secret (`true` suppresses raw
    /// values in every validation diagnostic, replacing them with `"[REDACTED]"`).
    #[must_use]
    pub const fn secret(mut self, is_secret: bool) -> Self {
        self.secret_override = Some(is_secret);
        self
    }

    /// Returns the configuration key name targeted by this rule.
    pub fn field_name(&self) -> &str {
        &self.field
    }

    /// Returns `true` if diagnostics for this field must mask the raw value.
    pub fn is_secret(&self) -> bool {
        self.secret_override
            .unwrap_or_else(|| is_sensitive_key(&self.field))
    }

    fn evaluate(&self, raw_value: Option<&str>, errors: &mut Vec<ConfigValidationError>) {
        let Some(raw) = raw_value else {
            if self.is_required {
                errors.push(ConfigValidationError::new(
                    &self.field,
                    "required",
                    format!("required configuration field '{}' is missing", self.field),
                ));
            }
            return;
        };

        let is_secret = self.is_secret();
        let display_value = |v: &str| -> String {
            if is_secret {
                REDACTED_VALUE.to_owned()
            } else {
                format!("'{v}'")
            }
        };

        if self.require_non_empty && raw.trim().is_empty() {
            errors.push(ConfigValidationError::new(
                &self.field,
                "non_empty",
                format!(
                    "configuration field '{}' must not be empty or whitespace",
                    self.field
                ),
            ));
        }

        if let Some((min, max)) = self.int_bounds {
            self.evaluate_int_range(raw, min, max, is_secret, errors);
        }

        if self.require_bool {
            let trimmed = raw.trim();
            if !trimmed.eq_ignore_ascii_case("true") && !trimmed.eq_ignore_ascii_case("false") {
                errors.push(ConfigValidationError::new(
                    &self.field,
                    "bool_flag",
                    format!(
                        "configuration field '{}' value {} is not a valid boolean flag (expected 'true' or 'false')",
                        self.field,
                        display_value(raw)
                    ),
                ));
            }
        }

        if let Some(allowed) = &self.allowed_values
            && !allowed.iter().any(|candidate| candidate == raw)
        {
            errors.push(ConfigValidationError::new(
                &self.field,
                "one_of",
                format!(
                    "configuration field '{}' value {} must be one of [{}]",
                    self.field,
                    display_value(raw),
                    allowed.join(", ")
                ),
            ));
        }

        if let Some(expected_prefix) = &self.required_prefix
            && !raw.starts_with(expected_prefix)
        {
            errors.push(ConfigValidationError::new(
                &self.field,
                "prefix",
                format!(
                    "configuration field '{}' value {} must start with prefix '{expected_prefix}'",
                    self.field,
                    display_value(raw)
                ),
            ));
        }
    }

    fn evaluate_int_range(
        &self,
        raw: &str,
        min: i64,
        max: i64,
        is_secret: bool,
        errors: &mut Vec<ConfigValidationError>,
    ) {
        if let Ok(parsed) = raw.trim().parse::<i64>() {
            if parsed < min || parsed > max {
                let shown = if is_secret {
                    REDACTED_VALUE.to_owned()
                } else {
                    parsed.to_string()
                };
                errors.push(ConfigValidationError::new(
                    &self.field,
                    "int_range",
                    format!(
                        "configuration field '{}' value {shown} is outside allowed range [{min}, {max}]",
                        self.field
                    ),
                ));
            }
        } else {
            let shown = if is_secret {
                REDACTED_VALUE.to_owned()
            } else {
                format!("'{raw}'")
            };
            errors.push(ConfigValidationError::new(
                &self.field,
                "int_range",
                format!(
                    "configuration field '{}' value {shown} is not a valid integer (expected range [{min}, {max}])",
                    self.field
                ),
            ));
        }
    }
}

/// Declarative configuration schema evaluating all [`ConfigFieldRule`]s in a
/// single pass and returning every violation together.
#[derive(Debug, Clone, Default)]
pub struct ConfigSchema {
    rules: Vec<ConfigFieldRule>,
}

impl ConfigSchema {
    /// Creates an empty [`ConfigSchema`].
    pub const fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Appends a [`ConfigFieldRule`] (builder style).
    #[must_use]
    pub fn field(mut self, rule: ConfigFieldRule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Appends a [`ConfigFieldRule`] in place.
    pub fn add_field(&mut self, rule: ConfigFieldRule) -> &mut Self {
        self.rules.push(rule);
        self
    }

    /// Returns the slice of registered [`ConfigFieldRule`]s in declaration order.
    pub fn rules(&self) -> &[ConfigFieldRule] {
        &self.rules
    }

    /// Validates `config` against every registered rule in a single pass.
    ///
    /// # Errors
    ///
    /// Returns `Err(Vec<ConfigValidationError>)` containing every detected
    /// violation across all fields (never echoing values of secret fields).
    pub fn validate(&self, config: &ConfigRoot) -> Result<(), Vec<ConfigValidationError>> {
        self.validate_with(|key| config.get_str(key))
    }

    /// Validates a [`LayeredConfig`] against every registered rule in a single pass.
    ///
    /// # Errors
    ///
    /// Returns `Err(Vec<ConfigValidationError>)` containing every detected
    /// violation across all fields.
    pub fn validate_layered(
        &self,
        config: &LayeredConfig,
    ) -> Result<(), Vec<ConfigValidationError>> {
        self.validate_with(|key| config.get_str(key))
    }

    /// Validates a flat `BTreeMap<String, String>` (such as output from
    /// [`crate::parse_dotenv`]) against every registered rule in a single pass.
    ///
    /// Lookup checks exact key first, then falls back to ASCII case-insensitive
    /// normalized key lookup.
    ///
    /// # Errors
    ///
    /// Returns `Err(Vec<ConfigValidationError>)` containing every detected
    /// violation across all fields.
    pub fn validate_map(
        &self,
        values: &BTreeMap<String, String>,
    ) -> Result<(), Vec<ConfigValidationError>> {
        let normalized_index: BTreeMap<String, &str> = values
            .iter()
            .map(|(k, v)| (normalize_key(k), v.as_str()))
            .collect();

        self.validate_with(|key| {
            values
                .get(key)
                .map(String::as_str)
                .or_else(|| normalized_index.get(&normalize_key(key)).copied())
        })
    }

    /// Validates `config` and converts any collected violations into a single
    /// structured [`ForgeError`] under [`ERR_CONFIG_SCHEMA_VALIDATION`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CONFIG_SCHEMA_VALIDATION`] summarizing every violation when
    /// one or more rules fail.
    pub fn validate_to_forge_error(&self, config: &ConfigRoot) -> forge_foundation::Result<()> {
        match self.validate(config) {
            Ok(()) => Ok(()),
            Err(errors) => {
                let summary: Vec<String> = errors.iter().map(ToString::to_string).collect();
                Err(ForgeError::new(
                    ERR_CONFIG_SCHEMA_VALIDATION,
                    format!(
                        "configuration schema validation failed with {} error(s): {}",
                        errors.len(),
                        summary.join("; ")
                    ),
                ))
            }
        }
    }

    fn validate_with<'a, F>(&self, mut lookup: F) -> Result<(), Vec<ConfigValidationError>>
    where
        F: FnMut(&str) -> Option<&'a str>,
    {
        let mut errors = Vec::new();
        for rule in &self.rules {
            let value = lookup(&rule.field);
            rule.evaluate(value, &mut errors);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}
