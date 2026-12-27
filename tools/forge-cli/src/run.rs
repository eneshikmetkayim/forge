//! Implementation of
//! `forge run <path-to-dll> [--interpreter|--jit|--tiered|--tier2] [--hot-threshold <n>] [--max-steps <n>] [--max-depth <n>] [--json]`.
//!
//! Executes managed `.NET 10` assemblies purely on FORGE's independent [`forge_clr`] runtime
//! (reusing [`forge_run::run_assembly`] for standard streaming text mode and [`ForgeClrRuntime`]
//! for Tier 2 streaming diagnostics and buffered `--json` execution reports).

use std::path::Path;

use forge_clr::{
    CompileReport, ExecutionConfig, ExecutionMode, ExecutionResult, ForgeClrRuntime, GcStats,
    ManagedAssembly, OptLevel, StandardHostIo, TieredStats,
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

/// Serializable projection of [`forge_clr::TieredStats`] and Tier 2 promotion telemetry
/// included in [`RunReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TieredStatsReport {
    /// Total method calls executed on Tier 0 (`forge-interpreter`).
    pub tier0_calls: u64,
    /// Total method calls executed natively on the promoted x64 JIT tier (Tier 1 or Tier 2).
    pub tier1_jit_calls: u64,
    /// Total distinct methods promoted from Tier 0 to native x64 JIT code.
    pub promoted_methods: u64,
    /// Total distinct methods promoted specifically at Tier 2 optimizing x64 JIT (`OptLevel::Tier2Optimizing`).
    #[serde(default)]
    pub tier2_promoted_methods: u64,
    /// Total hardware registers allocated across Tier 2 compiled functions.
    #[serde(default)]
    pub tier2_registers_allocated: usize,
    /// Total native JIT calls served directly from `JitCodeCache` without recompilation.
    pub jit_cache_hits: u64,
    /// Total distinct methods permanently marked `Tier0Only` after failing JIT eligibility.
    pub tier0_only_fallbacks: u64,
    /// Total `GcHeap::collect` cycles triggered from native JIT safepoint polls.
    pub safepoint_gc_cycles: u64,
    /// Total unreachable managed objects reclaimed during native JIT safepoint GC cycles.
    pub safepoint_reclaimed_objects: u64,
    /// Total managed heap allocations performed directly by native JIT code.
    #[serde(default)]
    pub jit_allocations: u64,
    /// Total generational write-barrier hooks executed on reference-field stores in native JIT code.
    #[serde(default)]
    pub write_barrier_hits: u64,
    /// Total managed CLR exceptions cleanly unwound from native JIT frames into `forge-eh`.
    #[serde(default)]
    pub jit_exceptions_unwound: u64,
}

impl From<TieredStats> for TieredStatsReport {
    fn from(stats: TieredStats) -> Self {
        Self {
            tier0_calls: stats.tier0_calls,
            tier1_jit_calls: stats.tier1_jit_calls,
            promoted_methods: stats.promoted_methods,
            tier2_promoted_methods: 0,
            tier2_registers_allocated: 0,
            jit_cache_hits: stats.jit_cache_hits,
            tier0_only_fallbacks: stats.tier0_only_fallbacks,
            safepoint_gc_cycles: stats.safepoint_gc_cycles,
            safepoint_reclaimed_objects: stats.safepoint_reclaimed_objects,
            jit_allocations: stats.jit_allocations,
            write_barrier_hits: stats.write_barrier_hits,
            jit_exceptions_unwound: stats.jit_exceptions_unwound,
        }
    }
}

impl TieredStatsReport {
    /// Builds a [`TieredStatsReport`] enriched with per-module [`CompileReport`] Tier 2
    /// promotion and register-allocation counts from [`forge_clr::JitCodeCache`].
    #[must_use]
    pub fn from_runtime_stats(stats: TieredStats, compile_reports: &[CompileReport]) -> Self {
        let mut report = Self::from(stats);
        let mut tier2_promoted = 0_u64;
        let mut tier2_regs = 0_usize;
        for compiled in compile_reports {
            if compiled.opt_level == OptLevel::Tier2Optimizing {
                tier2_promoted = tier2_promoted.saturating_add(1);
                tier2_regs = tier2_regs.saturating_add(compiled.registers_allocated);
            }
        }
        report.tier2_promoted_methods = tier2_promoted;
        report.tier2_registers_allocated = tier2_regs;
        report
    }
}

/// Structured machine-readable output of `forge run --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunReport {
    /// Active `ForgeCLR` execution mode label (`"interpreter"`, `"jit"`, `"tiered"`, or
    /// `"tiered-tier2"`).
    pub execution_mode: String,
    /// Active native JIT optimization tier (`"tier1"` or `"tier2"`) when running in a tiered mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jit_opt_level: Option<String>,
    /// Effective Tier 0 -> native JIT hot-call promotion threshold when running in a tiered mode.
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
    /// Deterministic Tier 0 -> Tier 1/2 compilation, cache-hit, and safepoint GC statistics.
    pub tiered_stats: TieredStatsReport,
}

/// Returns the canonical machine-readable label for an [`ExecutionMode`].
pub const fn execution_mode_label(mode: ExecutionMode) -> &'static str {
    match mode {
        ExecutionMode::InterpreterOnly => "interpreter",
        ExecutionMode::JitWithInterpreterFallback => "jit",
        ExecutionMode::TieredJit(cfg) => match cfg.opt_level {
            OptLevel::Tier1Baseline => "tiered",
            OptLevel::Tier2Optimizing => "tiered-tier2",
        },
    }
}

/// Returns the canonical machine-readable label for an [`OptLevel`].
pub const fn jit_opt_level_label(level: OptLevel) -> &'static str {
    match level {
        OptLevel::Tier1Baseline => "tier1",
        OptLevel::Tier2Optimizing => "tier2",
    }
}

/// Formats a concise human-readable diagnostic summary of tiered JIT promotion metrics.
pub fn format_tiered_summary_text(
    execution_mode: ExecutionMode,
    stats: &TieredStatsReport,
) -> String {
    let mode_label = execution_mode_label(execution_mode);
    match execution_mode {
        ExecutionMode::TieredJit(cfg) => format!(
            "[forge run] mode={mode_label} opt_level={} hot_threshold={} promoted={} (tier2={}, regs={}) jit_calls={} cache_hits={} tier0_calls={} fallbacks={}",
            jit_opt_level_label(cfg.opt_level),
            cfg.effective_threshold(),
            stats.promoted_methods,
            stats.tier2_promoted_methods,
            stats.tier2_registers_allocated,
            stats.tier1_jit_calls,
            stats.jit_cache_hits,
            stats.tier0_calls,
            stats.tier0_only_fallbacks,
        ),
        ExecutionMode::InterpreterOnly | ExecutionMode::JitWithInterpreterFallback => {
            format!("[forge run] mode={mode_label}")
        }
    }
}

/// Executes a managed `.NET 10` assembly in streaming text mode.
///
/// Streams managed `System.Console` output directly to process `stdout`. When running with
/// Tier 2 optimizing JIT promotion (`--tier2`), emits a single concise Tier 2 promotion
/// diagnostic line to `stderr` so `stdout` remains strictly equal to managed program output.
///
/// # Errors
///
/// Returns a [`forge_foundation::ForgeError`] if loading or managed execution fails.
pub fn run_streaming(
    path: &Path,
    config: ExecutionConfig,
    execution_mode: ExecutionMode,
) -> Result<ExecutionResult> {
    if let ExecutionMode::TieredJit(cfg) = execution_mode
        && cfg.opt_level == OptLevel::Tier2Optimizing
    {
        let assembly = ManagedAssembly::from_file(path)?;
        let mut runtime = ForgeClrRuntime::with_host_io(config, StandardHostIo::new())
            .with_execution_mode(execution_mode);
        let outcome = runtime.execute_entry_point(&assembly)?;
        let compile_reports = runtime.jit_cache().compiled_reports();
        let tiered_stats =
            TieredStatsReport::from_runtime_stats(runtime.tiered_stats(), &compile_reports);
        eprintln!(
            "{}",
            format_tiered_summary_text(execution_mode, &tiered_stats)
        );
        return Ok(outcome);
    }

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
    let compile_reports = runtime.jit_cache().compiled_reports();
    let tiered_stats =
        TieredStatsReport::from_runtime_stats(runtime.tiered_stats(), &compile_reports);
    let (jit_opt_level, hot_call_threshold) = match execution_mode {
        ExecutionMode::TieredJit(cfg) => (
            Some(jit_opt_level_label(cfg.opt_level).to_owned()),
            Some(cfg.effective_threshold()),
        ),
        ExecutionMode::InterpreterOnly | ExecutionMode::JitWithInterpreterFallback => (None, None),
    };

    Ok(RunReport {
        execution_mode: execution_mode_label(execution_mode).to_owned(),
        jit_opt_level,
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
    use forge_clr::TieredConfig;

    #[test]
    fn run_report_json_round_trip() -> core::result::Result<(), Box<dyn std::error::Error>> {
        let report = RunReport {
            execution_mode: String::from("tiered-tier2"),
            jit_opt_level: Some(String::from("tier2")),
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
                tier2_promoted_methods: 1,
                tier2_registers_allocated: 4,
                jit_cache_hits: 9,
                tier0_only_fallbacks: 1,
                safepoint_gc_cycles: 0,
                safepoint_reclaimed_objects: 0,
                jit_allocations: 0,
                write_barrier_hits: 0,
                jit_exceptions_unwound: 0,
            },
        };
        let json = serde_json::to_string_pretty(&report)?;
        let decoded: RunReport = serde_json::from_str(&json)?;
        assert_eq!(decoded, report);

        let mode = ExecutionMode::TieredJit(
            TieredConfig::new(2).with_opt_level(OptLevel::Tier2Optimizing),
        );
        assert_eq!(execution_mode_label(mode), "tiered-tier2");
        let summary = format_tiered_summary_text(mode, &report.tiered_stats);
        assert!(summary.contains("mode=tiered-tier2"));
        assert!(summary.contains("opt_level=tier2"));
        assert!(summary.contains("tier2=1"));
        assert!(summary.contains("regs=4"));
        Ok(())
    }
}
