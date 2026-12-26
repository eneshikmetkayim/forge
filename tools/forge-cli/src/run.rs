//! Implementation of
//! `forge run <path-to-dll> [--interpreter|--jit|--tiered] [--hot-threshold <n>] [--max-steps <n>] [--max-depth <n>] [--json]`.
//!
//! Executes managed `.NET 10` assemblies purely on FORGE's independent [`forge_clr`] runtime
//! (reusing [`forge_run::run_assembly`] for streaming text mode and [`ForgeClrRuntime`] for
//! buffered `--json` execution reports).

use std::path::Path;

use forge_clr::{
    ExecutionConfig, ExecutionMode, ExecutionResult, ForgeClrRuntime, GcStats, ManagedAssembly,
    TieredStats,
};
use forge_foundation::Result;
use forge_run::{RunOptions, run_assembly};
use serde::{Deserialize, Serialize};

/// Serializable projection of [`forge_clr::GcStats`] included in [`RunReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GcStatsReport {
    /// Total number of managed object allocations performed over the heap's lifetime.
    pub total_allocations: u64,
    /// Current number of live managed objects on the heap after execution.
    pub live_objects: usize,
    /// Total number of mark-sweep GC cycles executed.
    pub collections_run: u64,
    /// Total number of unreachable managed objects reclaimed across all cycles.
    pub total_reclaimed: u64,
    /// Peak number of simultaneously live objects observed.
    pub peak_live_objects: usize,
}

impl From<GcStats> for GcStatsReport {
    fn from(stats: GcStats) -> Self {
        Self {
            total_allocations: stats.total_allocations,
            live_objects: stats.live_objects,
            collections_run: stats.collections_run,
            total_reclaimed: stats.total_reclaimed,
            peak_live_objects: stats.peak_live_objects,
        }
    }
}

/// Serializable projection of [`forge_clr::TieredStats`] included in [`RunReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TieredStatsReport {
    /// Total method calls executed on Tier 0 (`forge-interpreter`).
    pub tier0_calls: u64,
    /// Total method calls executed natively on Tier 1 (custom Windows x64 JIT).
    pub tier1_jit_calls: u64,
    /// Total distinct methods promoted from Tier 0 to Tier 1 native code.
    pub promoted_methods: u64,
    /// Total Tier 1 calls served directly from `JitCodeCache` without recompilation.
    pub jit_cache_hits: u64,
    /// Total distinct methods permanently marked `Tier0Only` after failing JIT eligibility.
    pub tier0_only_fallbacks: u64,
    /// Total `GcHeap::collect` cycles triggered from native JIT safepoint polls.
    pub safepoint_gc_cycles: u64,
    /// Total unreachable managed objects reclaimed during native JIT safepoint GC cycles.
    pub safepoint_reclaimed_objects: u64,
}

impl From<TieredStats> for TieredStatsReport {
    fn from(stats: TieredStats) -> Self {
        Self {
            tier0_calls: stats.tier0_calls,
            tier1_jit_calls: stats.tier1_jit_calls,
            promoted_methods: stats.promoted_methods,
            jit_cache_hits: stats.jit_cache_hits,
            tier0_only_fallbacks: stats.tier0_only_fallbacks,
            safepoint_gc_cycles: stats.safepoint_gc_cycles,
            safepoint_reclaimed_objects: stats.safepoint_reclaimed_objects,
        }
    }
}

/// Structured machine-readable output of `forge run --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunReport {
    /// Active `ForgeCLR` execution mode label (`"interpreter"`, `"jit"`, or `"tiered"`).
    pub execution_mode: String,
    /// Effective Tier 0 -> Tier 1 hot-call promotion threshold when running in `"tiered"` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hot_call_threshold: Option<u32>,
    /// Managed process exit code (`0` for `void Main` or the returned `int32`).
    pub exit_code: i32,
    /// Exact captured managed `System.Console` standard output.
    pub stdout: String,
    /// Total number of `CIL` instructions executed on Tier 0 by `ForgeCLR`.
    pub instructions_executed: u64,
    /// Cumulative `ForgeCLR` non-moving mark-sweep GC statistics.
    pub gc_stats: GcStatsReport,
    /// Deterministic Tier 0 -> Tier 1 compilation, cache-hit, and safepoint GC statistics.
    pub tiered_stats: TieredStatsReport,
}

/// Returns the canonical machine-readable label for an [`ExecutionMode`].
pub const fn execution_mode_label(mode: ExecutionMode) -> &'static str {
    match mode {
        ExecutionMode::InterpreterOnly => "interpreter",
        ExecutionMode::JitWithInterpreterFallback => "jit",
        ExecutionMode::TieredJit(_) => "tiered",
    }
}

/// Executes a managed `.NET 10` assembly in streaming text mode by delegating directly to
/// [`forge_run::run_assembly`].
///
/// # Errors
///
/// Returns a [`forge_foundation::ForgeError`] if loading or managed execution fails.
pub fn run_streaming(
    path: &Path,
    config: ExecutionConfig,
    execution_mode: ExecutionMode,
) -> Result<ExecutionResult> {
    let options = RunOptions {
        path: path.to_path_buf(),
        config,
        execution_mode,
    };
    run_assembly(&options)
}

/// Executes a managed `.NET 10` assembly with buffered stdout capture and returns a
/// structured [`RunReport`] suitable for `--json` output.
///
/// # Errors
///
/// Returns a [`forge_foundation::ForgeError`] if loading or managed execution fails.
pub fn run_buffered(
    path: &Path,
    config: ExecutionConfig,
    execution_mode: ExecutionMode,
) -> Result<RunReport> {
    let assembly = ManagedAssembly::from_file(path)?;
    let mut runtime = ForgeClrRuntime::with_config(config).with_execution_mode(execution_mode);
    let outcome = runtime.execute_entry_point(&assembly)?;
    let gc_stats = GcStatsReport::from(runtime.gc_stats());
    let tiered_stats = TieredStatsReport::from(runtime.tiered_stats());
    let hot_call_threshold = match execution_mode {
        ExecutionMode::TieredJit(cfg) => Some(cfg.effective_threshold()),
        ExecutionMode::InterpreterOnly | ExecutionMode::JitWithInterpreterFallback => None,
    };

    Ok(RunReport {
        execution_mode: execution_mode_label(execution_mode).to_owned(),
        hot_call_threshold,
        exit_code: outcome.exit_code,
        stdout: outcome.stdout,
        instructions_executed: outcome.instructions_executed,
        gc_stats,
        tiered_stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_report_json_round_trip() -> core::result::Result<(), Box<dyn std::error::Error>> {
        let report = RunReport {
            execution_mode: String::from("tiered"),
            hot_call_threshold: Some(2),
            exit_code: 0,
            stdout: String::from("Hello from ForgeCLR!\r\n"),
            instructions_executed: 420,
            gc_stats: GcStatsReport {
                total_allocations: 12,
                live_objects: 8,
                collections_run: 1,
                total_reclaimed: 4,
                peak_live_objects: 10,
            },
            tiered_stats: TieredStatsReport {
                tier0_calls: 2,
                tier1_jit_calls: 10,
                promoted_methods: 1,
                jit_cache_hits: 9,
                tier0_only_fallbacks: 1,
                safepoint_gc_cycles: 0,
                safepoint_reclaimed_objects: 0,
            },
        };
        let json = serde_json::to_string_pretty(&report)?;
        let decoded: RunReport = serde_json::from_str(&json)?;
        assert_eq!(decoded, report);
        Ok(())
    }
}
