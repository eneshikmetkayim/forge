//! Bounded-memory latency percentile summaries (`p50`, `p90`, `p95`, `p99`) with
//! deterministic Prometheus summary exposition and JSON rendering.

use core::fmt::Write as _;
use std::collections::{BTreeMap, VecDeque};

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::prometheus::{
    ERR_INVALID_PROMETHEUS_OPERATION, validate_label_name, validate_metric_name,
};

/// Error code returned when constructing a [`LatencySummary`] with invalid parameters.
pub const ERR_INVALID_LATENCY_SUMMARY: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 508);

/// Deterministic point-in-time snapshot of a [`LatencySummary`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SummarySnapshot {
    /// Total number of duration observations recorded since creation or reset.
    pub count: u64,
    /// Cumulative sum of all recorded durations in microseconds (saturating).
    pub sum_us: u64,
    /// Minimum duration in microseconds within the active bounded sample window (`0` when empty).
    pub min_us: u64,
    /// Maximum duration in microseconds within the active bounded sample window (`0` when empty).
    pub max_us: u64,
    /// Arithmetic mean duration in microseconds across all observations (`0.0` when empty).
    pub mean_us: f64,
    /// 50th percentile (median) duration in microseconds.
    pub p50_us: u64,
    /// 90th percentile duration in microseconds.
    pub p90_us: u64,
    /// 95th percentile duration in microseconds.
    pub p95_us: u64,
    /// 99th percentile duration in microseconds.
    pub p99_us: u64,
}

impl SummarySnapshot {
    /// Renders this snapshot into a deterministic RFC 8259 JSON object string.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        let _ = writeln!(out, "  \"count\": {},", self.count);
        let _ = writeln!(out, "  \"sum_us\": {},", self.sum_us);
        let _ = writeln!(out, "  \"min_us\": {},", self.min_us);
        let _ = writeln!(out, "  \"max_us\": {},", self.max_us);
        out.push_str("  \"mean_us\": ");
        write_json_f64(self.mean_us, &mut out);
        out.push_str(",\n");
        let _ = writeln!(out, "  \"p50_us\": {},", self.p50_us);
        let _ = writeln!(out, "  \"p90_us\": {},", self.p90_us);
        let _ = writeln!(out, "  \"p95_us\": {},", self.p95_us);
        let _ = writeln!(out, "  \"p99_us\": {}", self.p99_us);
        out.push_str("}\n");
        out
    }
}

/// Bounded-memory ring-window latency summary computing deterministic percentiles.
///
/// Retains at most `max_samples` most-recent microsecond duration samples in a fixed
/// sliding ring buffer so memory usage remains strictly `O(max_samples)` regardless of
/// total request volume, while maintaining cumulative `count` and `sum_us` counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatencySummary {
    max_samples: usize,
    window: VecDeque<u64>,
    count: u64,
    sum_us: u64,
}

impl LatencySummary {
    /// Creates a new [`LatencySummary`] retaining at most `max_samples` duration samples.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_LATENCY_SUMMARY`] if `max_samples == 0`.
    pub fn new(max_samples: usize) -> Result<Self> {
        if max_samples == 0 {
            return Err(ForgeError::new(
                ERR_INVALID_LATENCY_SUMMARY,
                "LatencySummary max_samples must be at least 1",
            ));
        }
        Ok(Self {
            max_samples,
            window: VecDeque::with_capacity(max_samples.min(1024)),
            count: 0,
            sum_us: 0,
        })
    }

    /// Returns the configured maximum number of retained samples in the bounded ring window.
    pub const fn max_samples(&self) -> usize {
        self.max_samples
    }

    /// Returns the number of samples currently retained in memory (`<= max_samples()`).
    pub fn retained_samples(&self) -> usize {
        self.window.len()
    }

    /// Returns the total number of recorded observations since creation or last reset.
    pub const fn count(&self) -> u64 {
        self.count
    }

    /// Returns `true` if zero observations have been recorded.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Records a latency duration in microseconds into the bounded ring window.
    pub fn observe_us(&mut self, duration_us: u64) {
        if self.window.len() >= self.max_samples {
            let _ = self.window.pop_front();
        }
        self.window.push_back(duration_us);
        self.count = self.count.saturating_add(1);
        self.sum_us = self.sum_us.saturating_add(duration_us);
    }

    /// Clears all retained samples and resets cumulative `count` and `sum_us` counters.
    pub fn reset(&mut self) {
        self.window.clear();
        self.count = 0;
        self.sum_us = 0;
    }

    /// Computes a deterministic [`SummarySnapshot`] over the currently retained window
    /// and cumulative counters using exact nearest-rank percentiles (`p50`, `p90`, `p95`,
    /// `p99`).
    pub fn snapshot(&self) -> SummarySnapshot {
        if self.window.is_empty() {
            return SummarySnapshot {
                count: 0,
                sum_us: 0,
                min_us: 0,
                max_us: 0,
                mean_us: 0.0,
                p50_us: 0,
                p90_us: 0,
                p95_us: 0,
                p99_us: 0,
            };
        }

        let mut sorted: Vec<u64> = self.window.iter().copied().collect();
        sorted.sort_unstable();

        let min_us = sorted[0];
        let max_us = sorted[sorted.len() - 1];
        #[allow(clippy::cast_precision_loss)]
        let mean_us = if self.count == 0 {
            0.0
        } else {
            (self.sum_us as f64) / (self.count as f64)
        };

        SummarySnapshot {
            count: self.count,
            sum_us: self.sum_us,
            min_us,
            max_us,
            mean_us,
            p50_us: nearest_rank(&sorted, 50),
            p90_us: nearest_rank(&sorted, 90),
            p95_us: nearest_rank(&sorted, 95),
            p99_us: nearest_rank(&sorted, 99),
        }
    }

    /// Renders deterministic Prometheus 0.0.4 `summary` exposition lines for `metric_name`
    /// (`quantile="0.5"`, `"0.9"`, `"0.95"`, `"0.99"`, `_sum`, and `_count`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::prometheus::ERR_INVALID_PROMETHEUS_NAME`] if `metric_name` or any
    /// label key is invalid, or [`ERR_INVALID_PROMETHEUS_OPERATION`] if labels contain
    /// duplicate keys or the reserved `quantile` label key.
    pub fn render_prometheus(
        &self,
        metric_name: &str,
        help: &str,
        labels: &[(&str, &str)],
    ) -> Result<String> {
        validate_metric_name(metric_name)?;
        let mut label_map = BTreeMap::new();
        for &(key, value) in labels {
            validate_label_name(key)?;
            if key == "quantile" {
                return Err(ForgeError::new(
                    ERR_INVALID_PROMETHEUS_OPERATION,
                    "Prometheus summary label 'quantile' is reserved for summary quantiles",
                ));
            }
            if label_map.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err(ForgeError::new(
                    ERR_INVALID_PROMETHEUS_OPERATION,
                    format!("duplicate Prometheus label key '{key}'"),
                ));
            }
        }

        let snap = self.snapshot();
        let mut out = String::new();
        out.push_str("# HELP ");
        out.push_str(metric_name);
        out.push(' ');
        push_escaped_help(help, &mut out);
        out.push('\n');
        out.push_str("# TYPE ");
        out.push_str(metric_name);
        out.push_str(" summary\n");

        for (q_label, value) in [
            ("0.5", snap.p50_us),
            ("0.9", snap.p90_us),
            ("0.95", snap.p95_us),
            ("0.99", snap.p99_us),
        ] {
            out.push_str(metric_name);
            write_label_set(&label_map, Some(("quantile", q_label)), &mut out);
            let _ = writeln!(out, " {value}");
        }

        out.push_str(metric_name);
        out.push_str("_sum");
        write_label_set(&label_map, None, &mut out);
        let _ = writeln!(out, " {}", snap.sum_us);

        out.push_str(metric_name);
        out.push_str("_count");
        write_label_set(&label_map, None, &mut out);
        let _ = writeln!(out, " {}", snap.count);

        Ok(out)
    }

    /// Renders this summary's current [`SummarySnapshot`] as deterministic RFC 8259 JSON.
    pub fn render_json(&self) -> String {
        self.snapshot().to_json()
    }
}

fn nearest_rank(sorted: &[u64], percentile: usize) -> u64 {
    let n = sorted.len();
    let rank = n.saturating_mul(percentile).div_ceil(100).clamp(1, n);
    sorted[rank - 1]
}

fn write_json_f64(value: f64, out: &mut String) {
    if !value.is_finite() || value == 0.0 {
        out.push('0');
    } else {
        let _ = write!(out, "{value}");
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

fn push_escaped_label_value(val: &str, out: &mut String) {
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
}

fn write_label_set(
    labels: &BTreeMap<String, String>,
    extra: Option<(&str, &str)>,
    out: &mut String,
) {
    if labels.is_empty() && extra.is_none() {
        return;
    }
    out.push('{');
    let mut first = true;
    for (k, v) in labels {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(k);
        out.push_str("=\"");
        push_escaped_label_value(v, out);
        out.push('"');
    }
    if let Some((ek, ev)) = extra {
        if !first {
            out.push(',');
        }
        out.push_str(ek);
        out.push_str("=\"");
        push_escaped_label_value(ev, out);
        out.push('"');
    }
    out.push('}');
}
