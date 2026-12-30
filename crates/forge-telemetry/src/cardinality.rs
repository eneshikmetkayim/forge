//! Cardinality-guarded metric label admission preventing unbounded series memory growth.
//!
//! [`CardinalityGuard`] enforces a hard upper bound (`max_series`) on the number of
//! distinct label-set tuples admitted for a metric family. Once `max_series` distinct
//! tuples have been admitted, any additional novel label tuple deterministically collapses
//! into a single configured overflow bucket (`overflow_label_key` = `overflow_label_value`)
//! while incrementing [`CardinalityGuard::overflow_events`].

use std::collections::{BTreeMap, BTreeSet};

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::prometheus::{
    ERR_INVALID_PROMETHEUS_OPERATION, PrometheusCounter, PrometheusGauge, PrometheusHistogram,
    validate_label_name,
};

/// Error code returned when constructing a [`CardinalityGuard`] with invalid parameters.
pub const ERR_INVALID_CARDINALITY_CONFIG: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 507);

/// Default Prometheus label key emitted when series cardinality overflows.
pub const DEFAULT_OVERFLOW_LABEL_KEY: &str = "cardinality_overflow";

/// Default Prometheus label value emitted when series cardinality overflows.
pub const DEFAULT_OVERFLOW_LABEL_VALUE: &str = "__overflow__";

/// Result of passing a metric label set through [`CardinalityGuard::admit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedLabels {
    /// Final canonical sorted label map to record against the underlying metric.
    pub labels: BTreeMap<String, String>,
    /// `true` iff the input tuple exceeded `max_series` and was collapsed into the
    /// configured overflow bucket.
    pub overflowed: bool,
}

impl AdmittedLabels {
    /// Returns borrowed `(&str, &str)` label pairs in deterministic sorted key order,
    /// ready for [`PrometheusCounter`], [`PrometheusGauge`], or [`PrometheusHistogram`].
    pub fn as_pairs(&self) -> Vec<(&str, &str)> {
        self.labels
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }
}

/// Deterministic cardinality guard bounding distinct metric label-set tuples in memory.
///
/// Previously admitted label tuples continue to resolve directly without triggering
/// overflow even after the guard reaches `max_series`. Only novel tuples beyond
/// `max_series` collapse deterministically into the single overflow bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardinalityGuard {
    /// Maximum number of distinct label-set tuples admitted before overflow bucketing.
    pub max_series: usize,
    /// Label key emitted on the single collapsed overflow bucket.
    pub overflow_label_key: String,
    /// Label value emitted on the single collapsed overflow bucket.
    pub overflow_label_value: String,
    admitted: BTreeSet<BTreeMap<String, String>>,
    overflow_events: u64,
}

impl CardinalityGuard {
    /// Creates a new [`CardinalityGuard`] permitting at most `max_series` distinct label
    /// tuples before collapsing additional novel tuples into
    /// `(overflow_label_key, overflow_label_value)`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_CARDINALITY_CONFIG`] if `max_series == 0` or
    /// `overflow_label_value` is empty, or [`crate::prometheus::ERR_INVALID_PROMETHEUS_NAME`]
    /// if `overflow_label_key` is not a valid Prometheus label name.
    pub fn new(
        max_series: usize,
        overflow_label_key: impl Into<String>,
        overflow_label_value: impl Into<String>,
    ) -> Result<Self> {
        if max_series == 0 {
            return Err(ForgeError::new(
                ERR_INVALID_CARDINALITY_CONFIG,
                "CardinalityGuard max_series must be at least 1",
            ));
        }
        let overflow_label_key = overflow_label_key.into();
        let overflow_label_value = overflow_label_value.into();
        validate_label_name(&overflow_label_key)?;
        if overflow_label_value.is_empty() {
            return Err(ForgeError::new(
                ERR_INVALID_CARDINALITY_CONFIG,
                "CardinalityGuard overflow_label_value must not be empty",
            ));
        }
        Ok(Self {
            max_series,
            overflow_label_key,
            overflow_label_value,
            admitted: BTreeSet::new(),
            overflow_events: 0,
        })
    }

    /// Creates a [`CardinalityGuard`] with [`DEFAULT_OVERFLOW_LABEL_KEY`] and
    /// [`DEFAULT_OVERFLOW_LABEL_VALUE`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_CARDINALITY_CONFIG`] if `max_series == 0`.
    pub fn with_default_overflow(max_series: usize) -> Result<Self> {
        Self::new(
            max_series,
            DEFAULT_OVERFLOW_LABEL_KEY,
            DEFAULT_OVERFLOW_LABEL_VALUE,
        )
    }

    /// Returns the number of distinct non-overflow label tuples currently admitted.
    pub fn admitted_series(&self) -> usize {
        self.admitted.len()
    }

    /// Returns the cumulative number of admission attempts that collapsed into the
    /// overflow bucket.
    pub const fn overflow_events(&self) -> u64 {
        self.overflow_events
    }

    /// Returns `true` when `admitted_series() >= max_series`.
    pub fn is_at_capacity(&self) -> bool {
        self.admitted.len() >= self.max_series
    }

    /// Returns the single deterministic overflow bucket label map.
    pub fn overflow_bucket(&self) -> BTreeMap<String, String> {
        let mut bucket = BTreeMap::new();
        bucket.insert(
            self.overflow_label_key.clone(),
            self.overflow_label_value.clone(),
        );
        bucket
    }

    /// Validates and admits `labels` through this cardinality guard.
    ///
    /// - If the normalized label set was already admitted, returns it with
    ///   `overflowed = false`.
    /// - If `admitted_series() < max_series`, admits and returns it with
    ///   `overflowed = false`.
    /// - Otherwise increments `overflow_events` and returns the single deterministic
    ///   overflow bucket with `overflowed = true`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::prometheus::ERR_INVALID_PROMETHEUS_NAME`] if any label name is
    /// invalid, or [`ERR_INVALID_PROMETHEUS_OPERATION`] if duplicate label keys appear.
    pub fn admit(&mut self, labels: &[(&str, &str)]) -> Result<AdmittedLabels> {
        let mut map = BTreeMap::new();
        for &(key, value) in labels {
            validate_label_name(key)?;
            if map.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err(ForgeError::new(
                    ERR_INVALID_PROMETHEUS_OPERATION,
                    format!("duplicate Prometheus label key '{key}'"),
                ));
            }
        }
        Ok(self.admit_validated_map(map))
    }

    /// Validates and admits an owned `BTreeMap<String, String>` label set.
    ///
    /// # Errors
    ///
    /// Returns [`crate::prometheus::ERR_INVALID_PROMETHEUS_NAME`] if any label key is
    /// invalid.
    pub fn admit_map(&mut self, labels: BTreeMap<String, String>) -> Result<AdmittedLabels> {
        for key in labels.keys() {
            validate_label_name(key)?;
        }
        Ok(self.admit_validated_map(labels))
    }

    fn admit_validated_map(&mut self, map: BTreeMap<String, String>) -> AdmittedLabels {
        if self.admitted.contains(&map) {
            return AdmittedLabels {
                labels: map,
                overflowed: false,
            };
        }
        if self.admitted.len() < self.max_series {
            self.admitted.insert(map.clone());
            return AdmittedLabels {
                labels: map,
                overflowed: false,
            };
        }
        self.overflow_events = self.overflow_events.saturating_add(1);
        AdmittedLabels {
            labels: self.overflow_bucket(),
            overflowed: true,
        }
    }

    /// Guards `labels` and increments `counter` by `delta`, returning `Ok(true)` if the
    /// label tuple collapsed into the overflow bucket.
    ///
    /// # Errors
    ///
    /// Propagates label validation or counter operation errors.
    pub fn inc_counter(
        &mut self,
        counter: &PrometheusCounter,
        labels: &[(&str, &str)],
        delta: u64,
    ) -> Result<bool> {
        let admitted = self.admit(labels)?;
        let pairs = admitted.as_pairs();
        counter.inc_by_u64_labeled(&pairs, delta)?;
        Ok(admitted.overflowed)
    }

    /// Guards `labels` and sets `gauge` to `value`, returning `Ok(true)` if the label
    /// tuple collapsed into the overflow bucket.
    ///
    /// # Errors
    ///
    /// Propagates label validation or gauge operation errors.
    pub fn set_gauge(
        &mut self,
        gauge: &PrometheusGauge,
        labels: &[(&str, &str)],
        value: f64,
    ) -> Result<bool> {
        let admitted = self.admit(labels)?;
        let pairs = admitted.as_pairs();
        gauge.set_labeled(&pairs, value)?;
        Ok(admitted.overflowed)
    }

    /// Guards `labels` and observes `value` on `histogram`, returning `Ok(true)` if the
    /// label tuple collapsed into the overflow bucket.
    ///
    /// # Errors
    ///
    /// Propagates label validation or histogram operation errors.
    pub fn observe_histogram(
        &mut self,
        histogram: &PrometheusHistogram,
        labels: &[(&str, &str)],
        value: f64,
    ) -> Result<bool> {
        let admitted = self.admit(labels)?;
        let pairs = admitted.as_pairs();
        histogram.observe_labeled(&pairs, value)?;
        Ok(admitted.overflowed)
    }

    /// Clears all admitted series and resets `overflow_events` to `0`.
    pub fn reset(&mut self) {
        self.admitted.clear();
        self.overflow_events = 0;
    }
}
