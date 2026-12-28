//! Prometheus 0.0.4 text exposition metrics registry.
//!
//! Provides a thread-safe, zero-unsafe [`PrometheusRegistry`] supporting labeled
//! monotonic [`PrometheusCounter`]s (`u64` and non-negative finite `f64`),
//! [`PrometheusGauge`]s (`f64`), and cumulative [`PrometheusHistogram`]s with
//! automatic `+Inf` buckets, `_sum`, and `_count` series.
//!
//! Metric names, label names, and exposition formatting strictly follow the
//! Prometheus text exposition format 0.0.4 specification:
//!
//! - Metric names must match `[a-zA-Z_:][a-zA-Z0-9_:]*`.
//! - Label names must match `[a-zA-Z_][a-zA-Z0-9_]*` and must not start with
//!   the reserved `__` prefix.
//! - `# HELP` lines escape `\` and `\n`; label values escape `\`, `"`, and `\n`.
//! - All metrics, label sets, and label keys are emitted in deterministic sorted
//!   order with LF (`\n`) line endings.

use core::fmt::{self, Write as _};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::{Deserialize, Serialize};

/// Error code returned when a Prometheus metric name or label name is invalid.
pub const ERR_INVALID_PROMETHEUS_NAME: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 504);

/// Error code returned when a Prometheus metric operation is invalid (for
/// example, a negative counter increment, non-finite value, duplicate metric
/// registration, or reserved histogram `le` label).
pub const ERR_INVALID_PROMETHEUS_OPERATION: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 505);

/// Standard Prometheus HTTP/RPC latency histogram bucket boundaries (seconds).
pub const DEFAULT_LATENCY_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Prometheus metric family type declared in `# TYPE` exposition lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MetricType {
    /// Monotonically increasing counter (`counter`).
    Counter,
    /// Point-in-time arbitrary numeric gauge (`gauge`).
    Gauge,
    /// Cumulative observation distribution histogram (`histogram`).
    Histogram,
}

impl MetricType {
    /// Returns the Prometheus 0.0.4 `# TYPE` keyword.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
            Self::Histogram => "histogram",
        }
    }
}

/// Validates a Prometheus metric name against `[a-zA-Z_:][a-zA-Z0-9_:]*`.
///
/// # Errors
///
/// Returns [`ERR_INVALID_PROMETHEUS_NAME`] if `name` is empty or contains
/// characters outside the Prometheus metric name grammar.
pub fn validate_metric_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return Err(name_error("Prometheus metric name must not be empty"));
    }
    if !is_metric_first_byte(bytes[0]) {
        return Err(name_error(format!(
            "Prometheus metric name '{name}' must start with [a-zA-Z_:]"
        )));
    }
    if !bytes[1..].iter().all(|&b| is_metric_tail_byte(b)) {
        return Err(name_error(format!(
            "Prometheus metric name '{name}' must contain only [a-zA-Z0-9_:]"
        )));
    }
    Ok(())
}

/// Validates a Prometheus label name against `[a-zA-Z_][a-zA-Z0-9_]*` while
/// rejecting reserved `__`-prefixed internal label names.
///
/// # Errors
///
/// Returns [`ERR_INVALID_PROMETHEUS_NAME`] if `name` is empty, starts with
/// `__`, or contains invalid characters.
pub fn validate_label_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return Err(name_error("Prometheus label name must not be empty"));
    }
    if name.starts_with("__") {
        return Err(name_error(format!(
            "Prometheus label name '{name}' uses reserved '__' prefix"
        )));
    }
    if !is_label_first_byte(bytes[0]) {
        return Err(name_error(format!(
            "Prometheus label name '{name}' must start with [a-zA-Z_]"
        )));
    }
    if !bytes[1..].iter().all(|&b| is_label_tail_byte(b)) {
        return Err(name_error(format!(
            "Prometheus label name '{name}' must contain only [a-zA-Z0-9_]"
        )));
    }
    Ok(())
}

const fn is_metric_first_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':'
}

const fn is_metric_tail_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b':'
}

const fn is_label_first_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_label_tail_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn name_error(message: impl Into<String>) -> ForgeError {
    ForgeError::new(ERR_INVALID_PROMETHEUS_NAME, message)
}

fn op_error(message: impl Into<String>) -> ForgeError {
    ForgeError::new(ERR_INVALID_PROMETHEUS_OPERATION, message)
}

type LabelSet = BTreeMap<String, String>;

fn validate_labels(labels: &[(&str, &str)], forbid_le: bool) -> Result<LabelSet> {
    let mut map = BTreeMap::new();
    for &(key, value) in labels {
        validate_label_name(key)?;
        if forbid_le && key == "le" {
            return Err(op_error(
                "Prometheus histogram label 'le' is reserved for cumulative bucket boundaries",
            ));
        }
        if map.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(op_error(format!("duplicate Prometheus label key '{key}'")));
        }
    }
    Ok(map)
}

#[derive(Debug, Clone, Copy)]
enum CounterValue {
    Int(u64),
    Float(f64),
}

impl CounterValue {
    fn add_u64(&mut self, delta: u64) {
        match self {
            Self::Int(v) => {
                *v = v.saturating_add(delta);
            }
            Self::Float(v) => {
                #[allow(clippy::cast_precision_loss)]
                {
                    *v += delta as f64;
                }
            }
        }
    }

    fn add_f64(&mut self, delta: f64) {
        match self {
            Self::Int(v) => {
                #[allow(clippy::cast_precision_loss)]
                let next = (*v as f64) + delta;
                *self = Self::Float(next);
            }
            Self::Float(v) => {
                *v += delta;
            }
        }
    }

    fn as_f64(self) -> f64 {
        match self {
            Self::Int(v) => {
                #[allow(clippy::cast_precision_loss)]
                {
                    v as f64
                }
            }
            Self::Float(v) => v,
        }
    }

    fn write_prom(self, out: &mut String) {
        match self {
            Self::Int(v) => {
                let _ = write!(out, "{v}");
            }
            Self::Float(v) => write_prom_f64(v, out),
        }
    }
}

#[derive(Debug, Clone)]
struct HistogramSeries {
    bucket_counts: Vec<u64>,
    count: u64,
    sum: f64,
}

impl HistogramSeries {
    fn new(num_buckets: usize) -> Self {
        Self {
            bucket_counts: vec![0; num_buckets],
            count: 0,
            sum: 0.0,
        }
    }

    fn observe(&mut self, boundaries: &[f64], value: f64) {
        self.count = self.count.saturating_add(1);
        self.sum += value;
        for (idx, &bound) in boundaries.iter().enumerate() {
            if value <= bound {
                self.bucket_counts[idx] = self.bucket_counts[idx].saturating_add(1);
            }
        }
    }
}

#[derive(Debug, Clone)]
enum MetricFamilyData {
    Counter(BTreeMap<LabelSet, CounterValue>),
    Gauge(BTreeMap<LabelSet, f64>),
    Histogram {
        buckets: Vec<f64>,
        series: BTreeMap<LabelSet, HistogramSeries>,
    },
}

impl MetricFamilyData {
    const fn metric_type(&self) -> MetricType {
        match self {
            Self::Counter(_) => MetricType::Counter,
            Self::Gauge(_) => MetricType::Gauge,
            Self::Histogram { .. } => MetricType::Histogram,
        }
    }
}

#[derive(Debug, Clone)]
struct MetricFamily {
    help: String,
    data: MetricFamilyData,
}

#[derive(Debug, Default)]
struct RegistryState {
    families: BTreeMap<String, MetricFamily>,
}

/// Thread-safe, cloneable Prometheus 0.0.4 metrics registry.
///
/// Supports labeled monotonic counters, arbitrary gauges, and cumulative
/// histograms with deterministic text exposition via
/// [`Self::export_prometheus_text`].
#[derive(Clone, Default)]
pub struct PrometheusRegistry {
    state: Arc<Mutex<RegistryState>>,
}

impl PrometheusRegistry {
    /// Creates an empty [`PrometheusRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a monotonic [`PrometheusCounter`] metric family.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] if `name` is invalid, or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if a metric with `name` is already
    /// registered.
    pub fn register_counter(
        &self,
        name: impl Into<String>,
        help: impl Into<String>,
    ) -> Result<PrometheusCounter> {
        let name = name.into();
        validate_metric_name(&name)?;
        let help = help.into();

        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.families.contains_key(&name) {
            return Err(op_error(format!(
                "Prometheus metric '{name}' is already registered"
            )));
        }
        guard.families.insert(
            name.clone(),
            MetricFamily {
                help,
                data: MetricFamilyData::Counter(BTreeMap::new()),
            },
        );
        drop(guard);

        Ok(PrometheusCounter {
            name,
            state: Arc::clone(&self.state),
        })
    }

    /// Registers a [`PrometheusGauge`] metric family.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] if `name` is invalid, or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if a metric with `name` is already
    /// registered.
    pub fn register_gauge(
        &self,
        name: impl Into<String>,
        help: impl Into<String>,
    ) -> Result<PrometheusGauge> {
        let name = name.into();
        validate_metric_name(&name)?;
        let help = help.into();

        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.families.contains_key(&name) {
            return Err(op_error(format!(
                "Prometheus metric '{name}' is already registered"
            )));
        }
        guard.families.insert(
            name.clone(),
            MetricFamily {
                help,
                data: MetricFamilyData::Gauge(BTreeMap::new()),
            },
        );
        drop(guard);

        Ok(PrometheusGauge {
            name,
            state: Arc::clone(&self.state),
        })
    }

    /// Registers a cumulative [`PrometheusHistogram`] metric family with finite
    /// bucket upper boundaries (`+Inf` is automatically appended during
    /// exposition).
    ///
    /// Bucket boundaries are validated to be finite, sorted ascending, and
    /// deduplicated.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] if `name` is invalid, or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if any boundary is non-finite (`NaN`
    /// or `±Inf`) or if a metric with `name` is already registered.
    pub fn register_histogram(
        &self,
        name: impl Into<String>,
        help: impl Into<String>,
        buckets: &[f64],
    ) -> Result<PrometheusHistogram> {
        let name = name.into();
        validate_metric_name(&name)?;
        let help = help.into();

        let mut sorted_buckets = Vec::with_capacity(buckets.len());
        for &bound in buckets {
            if !bound.is_finite() {
                return Err(op_error(format!(
                    "Prometheus histogram '{name}' bucket boundary must be finite, got {bound}"
                )));
            }
            sorted_buckets.push(normalize_zero(bound));
        }
        sorted_buckets.sort_by(f64::total_cmp);
        sorted_buckets.dedup_by(|a, b| a.to_bits() == b.to_bits());

        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.families.contains_key(&name) {
            return Err(op_error(format!(
                "Prometheus metric '{name}' is already registered"
            )));
        }
        guard.families.insert(
            name.clone(),
            MetricFamily {
                help,
                data: MetricFamilyData::Histogram {
                    buckets: sorted_buckets.clone(),
                    series: BTreeMap::new(),
                },
            },
        );
        drop(guard);

        Ok(PrometheusHistogram {
            name,
            buckets: sorted_buckets,
            state: Arc::clone(&self.state),
        })
    }

    /// Looks up a previously registered [`PrometheusCounter`] by `name`.
    pub fn counter(&self, name: &str) -> Option<PrometheusCounter> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.families.get(name) {
            Some(MetricFamily {
                data: MetricFamilyData::Counter(_),
                ..
            }) => Some(PrometheusCounter {
                name: name.to_owned(),
                state: Arc::clone(&self.state),
            }),
            _ => None,
        }
    }

    /// Looks up a previously registered [`PrometheusGauge`] by `name`.
    pub fn gauge(&self, name: &str) -> Option<PrometheusGauge> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.families.get(name) {
            Some(MetricFamily {
                data: MetricFamilyData::Gauge(_),
                ..
            }) => Some(PrometheusGauge {
                name: name.to_owned(),
                state: Arc::clone(&self.state),
            }),
            _ => None,
        }
    }

    /// Looks up a previously registered [`PrometheusHistogram`] by `name`.
    pub fn histogram(&self, name: &str) -> Option<PrometheusHistogram> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.families.get(name) {
            Some(MetricFamily {
                data: MetricFamilyData::Histogram { buckets, .. },
                ..
            }) => Some(PrometheusHistogram {
                name: name.to_owned(),
                buckets: buckets.clone(),
                state: Arc::clone(&self.state),
            }),
            _ => None,
        }
    }

    /// Returns the number of registered metric families.
    pub fn metric_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .families
            .len()
    }

    /// Returns `true` if no metrics have been registered.
    pub fn is_empty(&self) -> bool {
        self.metric_count() == 0
    }

    /// Renders all registered metrics in deterministic Prometheus text
    /// exposition format `0.0.4`.
    ///
    /// Metric families are sorted lexicographically by metric name, series
    /// within each family are sorted lexicographically by their sorted label
    /// sets, and `# HELP` / label values are escaped per the Prometheus 0.0.4
    /// specification.
    pub fn export_prometheus_text(&self) -> String {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = String::new();

        for (name, family) in &guard.families {
            out.push_str("# HELP ");
            out.push_str(name);
            out.push(' ');
            push_escaped_help(&family.help, &mut out);
            out.push('\n');

            out.push_str("# TYPE ");
            out.push_str(name);
            out.push(' ');
            out.push_str(family.data.metric_type().as_str());
            out.push('\n');

            match &family.data {
                MetricFamilyData::Counter(series) => {
                    for (labels, value) in series {
                        out.push_str(name);
                        write_label_set(labels, None, &mut out);
                        out.push(' ');
                        value.write_prom(&mut out);
                        out.push('\n');
                    }
                }
                MetricFamilyData::Gauge(series) => {
                    for (labels, &value) in series {
                        out.push_str(name);
                        write_label_set(labels, None, &mut out);
                        out.push(' ');
                        write_prom_f64(value, &mut out);
                        out.push('\n');
                    }
                }
                MetricFamilyData::Histogram { buckets, series } => {
                    for (labels, hist) in series {
                        for (&bound, &bucket_count) in buckets.iter().zip(&hist.bucket_counts) {
                            let mut bound_str = String::new();
                            write_prom_f64(bound, &mut bound_str);
                            out.push_str(name);
                            out.push_str("_bucket");
                            write_label_set(labels, Some(("le", bound_str.as_str())), &mut out);
                            out.push(' ');
                            let _ = write!(out, "{bucket_count}");
                            out.push('\n');
                        }
                        out.push_str(name);
                        out.push_str("_bucket");
                        write_label_set(labels, Some(("le", "+Inf")), &mut out);
                        out.push(' ');
                        let _ = write!(out, "{}", hist.count);
                        out.push('\n');

                        out.push_str(name);
                        out.push_str("_sum");
                        write_label_set(labels, None, &mut out);
                        out.push(' ');
                        write_prom_f64(hist.sum, &mut out);
                        out.push('\n');

                        out.push_str(name);
                        out.push_str("_count");
                        write_label_set(labels, None, &mut out);
                        out.push(' ');
                        let _ = write!(out, "{}", hist.count);
                        out.push('\n');
                    }
                }
            }
        }

        out
    }
}

#[derive(Debug, Clone)]
pub(crate) enum PrometheusCounterSnapshot {
    Int(u64),
    Float(f64),
}

#[derive(Debug, Clone)]
pub(crate) struct PrometheusHistogramSnapshot {
    pub(crate) cumulative_buckets: Vec<u64>,
    pub(crate) count: u64,
    pub(crate) sum: f64,
}

#[derive(Debug, Clone)]
pub(crate) enum PrometheusFamilySnapshot {
    Counter(Vec<(BTreeMap<String, String>, PrometheusCounterSnapshot)>),
    Gauge(Vec<(BTreeMap<String, String>, f64)>),
    Histogram {
        buckets: Vec<f64>,
        series: Vec<(BTreeMap<String, String>, PrometheusHistogramSnapshot)>,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct PrometheusMetricSnapshot {
    pub(crate) name: String,
    pub(crate) help: String,
    pub(crate) data: PrometheusFamilySnapshot,
}

impl PrometheusRegistry {
    /// Captures a deterministic sorted snapshot of all registered metric
    /// families for internal serializers such as OTLP/JSON export.
    pub(crate) fn snapshot_families(&self) -> Vec<PrometheusMetricSnapshot> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .families
            .iter()
            .map(|(name, family)| {
                let data = match &family.data {
                    MetricFamilyData::Counter(series) => PrometheusFamilySnapshot::Counter(
                        series
                            .iter()
                            .map(|(labels, value)| {
                                let snap = match *value {
                                    CounterValue::Int(v) => PrometheusCounterSnapshot::Int(v),
                                    CounterValue::Float(v) => PrometheusCounterSnapshot::Float(v),
                                };
                                (labels.clone(), snap)
                            })
                            .collect(),
                    ),
                    MetricFamilyData::Gauge(series) => PrometheusFamilySnapshot::Gauge(
                        series.iter().map(|(l, &v)| (l.clone(), v)).collect(),
                    ),
                    MetricFamilyData::Histogram { buckets, series } => {
                        PrometheusFamilySnapshot::Histogram {
                            buckets: buckets.clone(),
                            series: series
                                .iter()
                                .map(|(labels, hist)| {
                                    (
                                        labels.clone(),
                                        PrometheusHistogramSnapshot {
                                            cumulative_buckets: hist.bucket_counts.clone(),
                                            count: hist.count,
                                            sum: hist.sum,
                                        },
                                    )
                                })
                                .collect(),
                        }
                    }
                };
                PrometheusMetricSnapshot {
                    name: name.clone(),
                    help: family.help.clone(),
                    data,
                }
            })
            .collect()
    }
}

impl fmt::Debug for PrometheusRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrometheusRegistry")
            .field("metric_count", &self.metric_count())
            .finish()
    }
}

/// Handle to a registered monotonic Prometheus `counter` metric family.
#[derive(Clone)]
pub struct PrometheusCounter {
    name: String,
    state: Arc<Mutex<RegistryState>>,
}

impl PrometheusCounter {
    /// Returns the registered metric name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Increments the unlabeled counter series by `1`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_OPERATION`] if the metric is no longer
    /// present in its registry.
    pub fn inc(&self) -> Result<()> {
        self.inc_by_u64_labeled(&[], 1)
    }

    /// Increments the unlabeled counter series by `delta`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_OPERATION`] if the metric is missing.
    pub fn inc_by_u64(&self, delta: u64) -> Result<()> {
        self.inc_by_u64_labeled(&[], delta)
    }

    /// Increments the unlabeled counter series by a non-negative finite `f64`
    /// `delta`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_OPERATION`] if `delta` is negative,
    /// `NaN`, or infinite.
    pub fn inc_by_f64(&self, delta: f64) -> Result<()> {
        self.inc_by_f64_labeled(&[], delta)
    }

    /// Increments the labeled counter series by `1`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if any label is invalid or
    /// duplicated.
    pub fn inc_labeled(&self, labels: &[(&str, &str)]) -> Result<()> {
        self.inc_by_u64_labeled(labels, 1)
    }

    /// Increments the labeled counter series by `delta`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if any label is invalid or
    /// duplicated.
    pub fn inc_by_u64_labeled(&self, labels: &[(&str, &str)], delta: u64) -> Result<()> {
        let label_set = validate_labels(labels, false)?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(MetricFamily {
            data: MetricFamilyData::Counter(series),
            ..
        }) = guard.families.get_mut(&self.name)
        else {
            return Err(op_error(format!(
                "Prometheus counter '{}' is not registered",
                self.name
            )));
        };
        series
            .entry(label_set)
            .or_insert(CounterValue::Int(0))
            .add_u64(delta);
        Ok(())
    }

    /// Increments the labeled counter series by a non-negative finite `f64`
    /// `delta`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_OPERATION`] if `delta` is negative,
    /// `NaN`, or infinite, or [`ERR_INVALID_PROMETHEUS_NAME`] if any label name
    /// is invalid.
    pub fn inc_by_f64_labeled(&self, labels: &[(&str, &str)], delta: f64) -> Result<()> {
        if !delta.is_finite() || delta < 0.0 {
            return Err(op_error(format!(
                "Prometheus counter '{}' increment must be finite and non-negative, got {delta}",
                self.name
            )));
        }
        let label_set = validate_labels(labels, false)?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(MetricFamily {
            data: MetricFamilyData::Counter(series),
            ..
        }) = guard.families.get_mut(&self.name)
        else {
            return Err(op_error(format!(
                "Prometheus counter '{}' is not registered",
                self.name
            )));
        };
        series
            .entry(label_set)
            .or_insert(CounterValue::Int(0))
            .add_f64(normalize_zero(delta));
        Ok(())
    }

    /// Returns the current counter value for `labels`, if recorded.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if `labels` are invalid.
    pub fn value(&self, labels: &[(&str, &str)]) -> Result<Option<f64>> {
        let label_set = validate_labels(labels, false)?;
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(MetricFamily {
            data: MetricFamilyData::Counter(series),
            ..
        }) = guard.families.get(&self.name)
        else {
            return Ok(None);
        };
        Ok(series.get(&label_set).copied().map(CounterValue::as_f64))
    }
}

impl fmt::Debug for PrometheusCounter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrometheusCounter")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Handle to a registered Prometheus `gauge` metric family.
#[derive(Clone)]
pub struct PrometheusGauge {
    name: String,
    state: Arc<Mutex<RegistryState>>,
}

impl PrometheusGauge {
    /// Returns the registered metric name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Sets the unlabeled gauge series to a finite `f64` value.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_OPERATION`] if `value` is not finite.
    pub fn set(&self, value: f64) -> Result<()> {
        self.set_labeled(&[], value)
    }

    /// Sets the labeled gauge series to a finite `f64` value.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] if any label is invalid or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if `value` is not finite.
    pub fn set_labeled(&self, labels: &[(&str, &str)], value: f64) -> Result<()> {
        if !value.is_finite() {
            return Err(op_error(format!(
                "Prometheus gauge '{}' value must be finite, got {value}",
                self.name
            )));
        }
        let label_set = validate_labels(labels, false)?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(MetricFamily {
            data: MetricFamilyData::Gauge(series),
            ..
        }) = guard.families.get_mut(&self.name)
        else {
            return Err(op_error(format!(
                "Prometheus gauge '{}' is not registered",
                self.name
            )));
        };
        series.insert(label_set, normalize_zero(value));
        Ok(())
    }

    /// Increments the unlabeled gauge series by `1.0`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_OPERATION`] if the gauge is missing.
    pub fn inc(&self) -> Result<()> {
        self.add_labeled(&[], 1.0)
    }

    /// Increments the labeled gauge series by `1.0`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if `labels` are invalid.
    pub fn inc_labeled(&self, labels: &[(&str, &str)]) -> Result<()> {
        self.add_labeled(labels, 1.0)
    }

    /// Decrements the unlabeled gauge series by `1.0`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_OPERATION`] if the gauge is missing.
    pub fn dec(&self) -> Result<()> {
        self.add_labeled(&[], -1.0)
    }

    /// Decrements the labeled gauge series by `1.0`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if `labels` are invalid.
    pub fn dec_labeled(&self, labels: &[(&str, &str)]) -> Result<()> {
        self.add_labeled(labels, -1.0)
    }

    /// Adds a finite `delta` to the unlabeled gauge series.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_OPERATION`] if `delta` is not finite.
    pub fn add(&self, delta: f64) -> Result<()> {
        self.add_labeled(&[], delta)
    }

    /// Adds a finite `delta` to the labeled gauge series.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] if any label is invalid or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if `delta` is not finite.
    pub fn add_labeled(&self, labels: &[(&str, &str)], delta: f64) -> Result<()> {
        if !delta.is_finite() {
            return Err(op_error(format!(
                "Prometheus gauge '{}' delta must be finite, got {delta}",
                self.name
            )));
        }
        let label_set = validate_labels(labels, false)?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(MetricFamily {
            data: MetricFamilyData::Gauge(series),
            ..
        }) = guard.families.get_mut(&self.name)
        else {
            return Err(op_error(format!(
                "Prometheus gauge '{}' is not registered",
                self.name
            )));
        };
        let entry = series.entry(label_set).or_insert(0.0);
        *entry = normalize_zero(*entry + delta);
        Ok(())
    }

    /// Subtracts a finite `delta` from the unlabeled gauge series.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_OPERATION`] if `delta` is not finite.
    pub fn sub(&self, delta: f64) -> Result<()> {
        self.add_labeled(&[], -delta)
    }

    /// Subtracts a finite `delta` from the labeled gauge series.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] if any label is invalid or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if `delta` is not finite.
    pub fn sub_labeled(&self, labels: &[(&str, &str)], delta: f64) -> Result<()> {
        self.add_labeled(labels, -delta)
    }

    /// Returns the current gauge value for `labels`, if recorded.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if `labels` are invalid.
    pub fn value(&self, labels: &[(&str, &str)]) -> Result<Option<f64>> {
        let label_set = validate_labels(labels, false)?;
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(MetricFamily {
            data: MetricFamilyData::Gauge(series),
            ..
        }) = guard.families.get(&self.name)
        else {
            return Ok(None);
        };
        Ok(series.get(&label_set).copied())
    }
}

impl fmt::Debug for PrometheusGauge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrometheusGauge")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Handle to a registered cumulative Prometheus `histogram` metric family.
#[derive(Clone)]
pub struct PrometheusHistogram {
    name: String,
    buckets: Vec<f64>,
    state: Arc<Mutex<RegistryState>>,
}

impl PrometheusHistogram {
    /// Returns the registered metric name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the sorted finite bucket upper boundaries (excluding implicit
    /// `+Inf`).
    pub fn buckets(&self) -> &[f64] {
        &self.buckets
    }

    /// Records an unlabeled finite observation.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_OPERATION`] if `value` is not finite.
    pub fn observe(&self, value: f64) -> Result<()> {
        self.observe_labeled(&[], value)
    }

    /// Records a labeled finite observation into all matching cumulative
    /// buckets, updating `_sum` and `_count`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] if any label name is invalid, or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if `value` is not finite or a
    /// reserved `le` label is supplied.
    pub fn observe_labeled(&self, labels: &[(&str, &str)], value: f64) -> Result<()> {
        if !value.is_finite() {
            return Err(op_error(format!(
                "Prometheus histogram '{}' observation must be finite, got {value}",
                self.name
            )));
        }
        let label_set = validate_labels(labels, true)?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(MetricFamily {
            data: MetricFamilyData::Histogram { buckets, series },
            ..
        }) = guard.families.get_mut(&self.name)
        else {
            return Err(op_error(format!(
                "Prometheus histogram '{}' is not registered",
                self.name
            )));
        };
        let entry = series
            .entry(label_set)
            .or_insert_with(|| HistogramSeries::new(buckets.len()));
        entry.observe(buckets, normalize_zero(value));
        Ok(())
    }

    /// Returns the total observation `_count` for `labels` (`0` if unrecorded).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if `labels` are invalid.
    pub fn sample_count(&self, labels: &[(&str, &str)]) -> Result<u64> {
        let label_set = validate_labels(labels, true)?;
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(MetricFamily {
            data: MetricFamilyData::Histogram { series, .. },
            ..
        }) = guard.families.get(&self.name)
        else {
            return Ok(0);
        };
        Ok(series.get(&label_set).map_or(0, |s| s.count))
    }

    /// Returns the cumulative observation `_sum` for `labels` (`0.0` if
    /// unrecorded).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_PROMETHEUS_NAME`] or
    /// [`ERR_INVALID_PROMETHEUS_OPERATION`] if `labels` are invalid.
    pub fn sample_sum(&self, labels: &[(&str, &str)]) -> Result<f64> {
        let label_set = validate_labels(labels, true)?;
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(MetricFamily {
            data: MetricFamilyData::Histogram { series, .. },
            ..
        }) = guard.families.get(&self.name)
        else {
            return Ok(0.0);
        };
        Ok(series.get(&label_set).map_or(0.0, |s| s.sum))
    }
}

impl fmt::Debug for PrometheusHistogram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrometheusHistogram")
            .field("name", &self.name)
            .field("buckets", &self.buckets)
            .finish_non_exhaustive()
    }
}

fn normalize_zero(value: f64) -> f64 {
    if value == 0.0 { 0.0 } else { value }
}

fn write_prom_f64(value: f64, out: &mut String) {
    if value.is_nan() {
        out.push_str("NaN");
    } else if value == f64::INFINITY {
        out.push_str("+Inf");
    } else if value == f64::NEG_INFINITY {
        out.push_str("-Inf");
    } else {
        let normalized = normalize_zero(value);
        let _ = write!(out, "{normalized}");
    }
}

fn push_escaped_help(help: &str, out: &mut String) {
    for ch in help.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
}

fn push_escaped_label_value(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
}

fn write_label_set(labels: &LabelSet, extra: Option<(&str, &str)>, out: &mut String) {
    if labels.is_empty() && extra.is_none() {
        return;
    }
    out.push('{');
    let mut first = true;
    for (key, value) in labels {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(key);
        out.push_str("=\"");
        push_escaped_label_value(value, out);
        out.push('"');
    }
    if let Some((key, value)) = extra {
        if !first {
            out.push(',');
        }
        out.push_str(key);
        out.push_str("=\"");
        push_escaped_label_value(value, out);
        out.push('"');
    }
    out.push('}');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_prometheus_metric_and_label_names_strictly() {
        for valid_metric in [
            "http_requests_total",
            "forge:cpu:seconds_total",
            "_internal_metric_1",
            ":leading_colon",
        ] {
            assert!(
                validate_metric_name(valid_metric).is_ok(),
                "expected valid metric name: {valid_metric}"
            );
        }

        for invalid_metric in ["", "9starts_with_digit", "bad-dash", "bad.dot", "bad space"] {
            let err = validate_metric_name(invalid_metric).err();
            assert!(err.is_some(), "expected rejection for '{invalid_metric}'");
            if let Some(err) = err {
                assert_eq!(err.code(), ERR_INVALID_PROMETHEUS_NAME);
            }
        }

        for valid_label in ["method", "status_code", "_single_underscore", "route_2"] {
            assert!(
                validate_label_name(valid_label).is_ok(),
                "expected valid label name: {valid_label}"
            );
        }

        for invalid_label in [
            "",
            "__name__",
            "__reserved",
            "0digit",
            "has:colon",
            "has-dash",
            "has.dot",
        ] {
            let err = validate_label_name(invalid_label).err();
            assert!(err.is_some(), "expected rejection for '{invalid_label}'");
            if let Some(err) = err {
                assert_eq!(err.code(), ERR_INVALID_PROMETHEUS_NAME);
            }
        }
    }

    #[test]
    fn counter_gauge_histogram_export_deterministic_prometheus_004_text() -> Result<()> {
        let registry = PrometheusRegistry::new();

        // Register out of alphabetical order to verify deterministic sorted exposition.
        let reqs = registry.register_counter(
            "http_requests_total",
            "Total HTTP requests\nwith \\ backslash",
        )?;
        let in_flight = registry.register_gauge("active_connections", "Active connections")?;
        let latency = registry.register_histogram(
            "request_duration_seconds",
            "Request latency in seconds",
            &[0.5, 0.1, 0.1, 0.25],
        )?;
        assert_eq!(latency.buckets(), &[0.1, 0.25, 0.5]);

        reqs.inc_by_u64_labeled(&[("status", "200"), ("method", "GET")], 3)?;
        reqs.inc_labeled(&[("method", "GET"), ("status", "200")])?;
        reqs.inc_by_f64_labeled(&[("method", "POST"), ("path", "a\"b\\c\nd")], 1.5)?;

        in_flight.set(5.0)?;
        in_flight.inc()?;
        in_flight.dec()?;
        in_flight.sub(2.5)?;
        in_flight.set_labeled(&[("pool", "worker")], -3.0)?;

        latency.observe_labeled(&[("route", "/items")], 0.05)?;
        latency.observe_labeled(&[("route", "/items")], 0.25)?;
        latency.observe_labeled(&[("route", "/items")], 0.75)?;

        assert_eq!(
            reqs.value(&[("method", "GET"), ("status", "200")])?,
            Some(4.0)
        );
        assert_eq!(in_flight.value(&[])?, Some(2.5));
        assert_eq!(latency.sample_count(&[("route", "/items")])?, 3);
        assert!((latency.sample_sum(&[("route", "/items")])? - 1.05).abs() < 1e-12);

        let text = registry.export_prometheus_text();
        let expected = "\
# HELP active_connections Active connections
# TYPE active_connections gauge
active_connections 2.5
active_connections{pool=\"worker\"} -3
# HELP http_requests_total Total HTTP requests\\nwith \\\\ backslash
# TYPE http_requests_total counter
http_requests_total{method=\"GET\",status=\"200\"} 4
http_requests_total{method=\"POST\",path=\"a\\\"b\\\\c\\nd\"} 1.5
# HELP request_duration_seconds Request latency in seconds
# TYPE request_duration_seconds histogram
request_duration_seconds_bucket{route=\"/items\",le=\"0.1\"} 1
request_duration_seconds_bucket{route=\"/items\",le=\"0.25\"} 2
request_duration_seconds_bucket{route=\"/items\",le=\"0.5\"} 2
request_duration_seconds_bucket{route=\"/items\",le=\"+Inf\"} 3
request_duration_seconds_sum{route=\"/items\"} 1.05
request_duration_seconds_count{route=\"/items\"} 3
";
        assert_eq!(text, expected);
        assert_eq!(registry.metric_count(), 3);
        Ok(())
    }

    #[test]
    fn rejects_negative_counter_increments_non_finite_values_and_reserved_labels() -> Result<()> {
        let registry = PrometheusRegistry::new();
        let counter = registry.register_counter("jobs_total", "Processed jobs")?;
        let gauge = registry.register_gauge("queue_depth", "Queue depth")?;
        let hist = registry.register_histogram("job_ms", "Job duration", &[1.0, 5.0])?;

        // Duplicate registration rejected.
        assert_eq!(
            registry
                .register_gauge("jobs_total", "duplicate")
                .err()
                .map(|e| e.code()),
            Some(ERR_INVALID_PROMETHEUS_OPERATION)
        );

        // Negative and non-finite counter increments rejected.
        for bad in [-0.001, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                counter.inc_by_f64(bad).err().map(|e| e.code()),
                Some(ERR_INVALID_PROMETHEUS_OPERATION)
            );
        }

        // Non-finite gauge values rejected.
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                gauge.set(bad).err().map(|e| e.code()),
                Some(ERR_INVALID_PROMETHEUS_OPERATION)
            );
        }

        // Non-finite histogram buckets and observations rejected.
        assert_eq!(
            registry
                .register_histogram("bad_hist", "bad", &[0.1, f64::INFINITY])
                .err()
                .map(|e| e.code()),
            Some(ERR_INVALID_PROMETHEUS_OPERATION)
        );
        assert_eq!(
            hist.observe(f64::NAN).err().map(|e| e.code()),
            Some(ERR_INVALID_PROMETHEUS_OPERATION)
        );

        // Reserved `le` label on histogram and `__` prefix rejected.
        assert_eq!(
            hist.observe_labeled(&[("le", "1.0")], 0.5)
                .err()
                .map(|e| e.code()),
            Some(ERR_INVALID_PROMETHEUS_OPERATION)
        );
        assert_eq!(
            counter
                .inc_labeled(&[("__internal", "x")])
                .err()
                .map(|e| e.code()),
            Some(ERR_INVALID_PROMETHEUS_NAME)
        );

        // Duplicate label keys rejected.
        assert_eq!(
            counter
                .inc_labeled(&[("env", "dev"), ("env", "prod")])
                .err()
                .map(|e| e.code()),
            Some(ERR_INVALID_PROMETHEUS_OPERATION)
        );
        Ok(())
    }
}
