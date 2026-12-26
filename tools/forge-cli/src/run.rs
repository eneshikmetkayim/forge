//! Implementation of `forge run <path-to-dll> [--max-steps <n>] [--max-depth <n>] [--json]`.
//!
//! Executes managed `.NET 10` assemblies purely on FORGE's independent [`forge_clr`] runtime
//! (reusing [`forge_run::run_assembly`] for streaming text mode and [`ForgeClrRuntime`] for
//! buffered `--json` execution reports).

use std::path::Path;

use forge_clr::{ExecutionConfig, ExecutionResult, ForgeClrRuntime, GcStats, ManagedAssembly};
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

/// Structured machine-readable output of `forge run --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunReport {
    /// Managed process exit code (`0` for `void Main` or the returned `int32`).
    pub exit_code: i32,
    /// Exact captured managed `System.Console` standard output.
    pub stdout: String,
    /// Total number of `CIL` instructions executed by `ForgeCLR`.
    pub instructions_executed: u64,
    /// Cumulative `ForgeCLR` non-moving mark-sweep GC statistics.
    pub gc_stats: GcStatsReport,
}

/// Executes a managed `.NET 10` assembly in streaming text mode by delegating directly to
/// [`forge_run::run_assembly`].
///
/// # Errors
///
/// Returns a [`forge_foundation::ForgeError`] if loading or managed execution fails.
pub fn run_streaming(path: &Path, config: ExecutionConfig) -> Result<ExecutionResult> {
    let options = RunOptions {
        path: path.to_path_buf(),
        config,
    };
    run_assembly(&options)
}

/// Executes a managed `.NET 10` assembly with buffered stdout capture and returns a
/// structured [`RunReport`] suitable for `--json` output.
///
/// # Errors
///
/// Returns a [`forge_foundation::ForgeError`] if loading or managed execution fails.
pub fn run_buffered(path: &Path, config: ExecutionConfig) -> Result<RunReport> {
    let assembly = ManagedAssembly::from_file(path)?;
    let mut runtime = ForgeClrRuntime::with_config(config);
    let outcome = runtime.execute_entry_point(&assembly)?;
    let gc_stats = GcStatsReport::from(runtime.gc_stats());

    Ok(RunReport {
        exit_code: outcome.exit_code,
        stdout: outcome.stdout,
        instructions_executed: outcome.instructions_executed,
        gc_stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_report_json_round_trip() -> core::result::Result<(), Box<dyn std::error::Error>> {
        let report = RunReport {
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
        };
        let json = serde_json::to_string_pretty(&report)?;
        let decoded: RunReport = serde_json::from_str(&json)?;
        assert_eq!(decoded, report);
        Ok(())
    }
}
