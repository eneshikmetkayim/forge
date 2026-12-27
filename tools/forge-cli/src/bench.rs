//! `forge bench` command planning, workspace discovery, invocation of
//! `benchmarks/forge-bench`, and structured benchmark result forwarding.

use core::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cli::BenchCliOptions;

/// Pure, testable execution plan for a `forge bench` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchCommandPlan {
    /// Toolchain executable (`"cargo"`).
    pub program: String,
    /// Arguments passed to [`Self::program`].
    pub args: Vec<String>,
    /// FORGE workspace root where `benchmarks/forge-bench` resides.
    pub working_dir: PathBuf,
}

impl BenchCommandPlan {
    /// Returns the full command line (`[program, arg1, ...]`) for structured reporting.
    pub fn command_line(&self) -> Vec<String> {
        let mut cmd = Vec::with_capacity(self.args.len() + 1);
        cmd.push(self.program.clone());
        cmd.extend(self.args.iter().cloned());
        cmd
    }
}

/// Structured machine-readable output of `forge bench [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchReport {
    /// Resolved FORGE workspace root containing `benchmarks/forge-bench`.
    pub workspace_root: String,
    /// Exact Cargo invocation executed.
    pub command: Vec<String>,
    /// Whether the benchmark run succeeded (`exit_code == 0`).
    pub success: bool,
    /// Exit code returned by `cargo run --release -p forge-bench`.
    pub exit_code: i32,
    /// Parsed JSON payload emitted by `forge-bench --json`, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub results: Option<Value>,
    /// Captured stdout from `forge-bench`.
    pub stdout: String,
    /// Captured stderr from Cargo / `forge-bench`.
    pub stderr: String,
}

/// Returns `true` when `dir` looks like a FORGE workspace containing
/// `Cargo.toml` and `benchmarks/forge-bench/Cargo.toml`.
pub fn looks_like_bench_workspace(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file()
        && dir
            .join("benchmarks")
            .join("forge-bench")
            .join("Cargo.toml")
            .is_file()
}

/// Walks upwards from `start` to locate the FORGE workspace root containing
/// `benchmarks/forge-bench`.
pub fn find_bench_workspace_root_from(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    while let Some(dir) = current {
        if looks_like_bench_workspace(dir) {
            return fs::canonicalize(dir)
                .ok()
                .or_else(|| Some(dir.to_path_buf()));
        }
        current = dir.parent();
    }
    None
}

/// Locates the FORGE workspace root containing `benchmarks/forge-bench` from the
/// current working directory or the `forge` executable path.
///
/// # Errors
///
/// Returns a structured [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`]
/// if no FORGE workspace containing `benchmarks/forge-bench` can be located.
pub fn resolve_bench_workspace_root() -> Result<PathBuf> {
    if let Ok(cwd) = std::env::current_dir()
        && let Some(found) = find_bench_workspace_root_from(&cwd)
    {
        return Ok(found);
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(found) = find_bench_workspace_root_from(&exe)
    {
        return Ok(found);
    }

    Err(ForgeError::tooling(
        785,
        "could not locate FORGE workspace root containing benchmarks/forge-bench",
    )
    .with_context("run `forge bench` from inside the FORGE repository workspace"))
}

/// Builds a deterministic, testable [`BenchCommandPlan`] invoking
/// `cargo run --release -p forge-bench -- ...` without spawning any subprocesses.
pub fn plan_bench_command(workspace_root: &Path, options: &BenchCliOptions) -> BenchCommandPlan {
    let mut args = vec![
        String::from("run"),
        String::from("--release"),
        String::from("-p"),
        String::from("forge-bench"),
        String::from("--"),
    ];

    if options.smoke {
        args.push(String::from("--smoke"));
    }
    if let Some(filter) = &options.filter {
        args.push(String::from("--filter"));
        args.push(filter.clone());
    }
    if let Some(warmup) = options.warmup {
        args.push(String::from("--warmup"));
        args.push(warmup.to_string());
    }
    if let Some(iterations) = options.iterations {
        args.push(String::from("--iterations"));
        args.push(iterations.to_string());
    }
    if options.json {
        args.push(String::from("--json"));
    }

    BenchCommandPlan {
        program: String::from("cargo"),
        args,
        working_dir: workspace_root.to_path_buf(),
    }
}

/// Locates `benchmarks/forge-bench`, executes the planned benchmark command,
/// and returns a structured [`BenchReport`].
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if the workspace cannot be located or if
/// spawning `cargo` fails.
pub fn run_bench(options: &BenchCliOptions) -> Result<BenchReport> {
    let workspace_root = resolve_bench_workspace_root()?;
    let plan = plan_bench_command(&workspace_root, options);

    let output = Command::new(&plan.program)
        .args(&plan.args)
        .current_dir(&plan.working_dir)
        .output()
        .map_err(|err| {
            ForgeError::tooling(786, "failed to launch `cargo` for `forge bench`")
                .with_context(plan.working_dir.display().to_string())
                .with_source(err)
        })?;

    let exit_code = output.status.code().unwrap_or(1);
    let success = output.status.success();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let results = if options.json && success {
        serde_json::from_str::<Value>(&stdout).ok()
    } else {
        None
    };

    Ok(BenchReport {
        workspace_root: workspace_root.display().to_string(),
        command: plan.command_line(),
        success,
        exit_code,
        results,
        stdout,
        stderr,
    })
}

/// Formats a [`BenchReport`] for human-readable terminal output.
pub fn format_bench_text(report: &BenchReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Bench ===");
    let _ = writeln!(out, "{:<18} {}", "Workspace:", report.workspace_root);
    let _ = writeln!(out, "{:<18} {}", "Command:", report.command.join(" "));
    let _ = writeln!(
        out,
        "{:<18} {} (exit code {})",
        "Status:",
        if report.success {
            "SUCCEEDED"
        } else {
            "FAILED"
        },
        report.exit_code
    );
    if !report.stdout.trim().is_empty() {
        let _ = writeln!(out, "\n{}", report.stdout.trim_end());
    }
    if !report.success && !report.stderr.trim().is_empty() {
        let _ = writeln!(out, "\nToolchain stderr:\n{}", report.stderr.trim_end());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_bench_command_with_all_forwarded_flags() {
        let root = PathBuf::from("C:/workspace/forge");
        let opts = BenchCliOptions {
            smoke: true,
            filter: Some(String::from("fib")),
            warmup: Some(2),
            iterations: Some(10),
            json: true,
        };
        let plan = plan_bench_command(&root, &opts);
        assert_eq!(plan.program, "cargo");
        assert_eq!(plan.working_dir, root);
        assert_eq!(
            plan.args,
            vec![
                "run",
                "--release",
                "-p",
                "forge-bench",
                "--",
                "--smoke",
                "--filter",
                "fib",
                "--warmup",
                "2",
                "--iterations",
                "10",
                "--json"
            ]
        );
        assert_eq!(plan.command_line()[0], "cargo");
    }

    #[test]
    fn plans_default_bench_command_without_optional_flags() {
        let root = PathBuf::from("C:/workspace/forge");
        let plan = plan_bench_command(&root, &BenchCliOptions::default());
        assert_eq!(
            plan.args,
            vec!["run", "--release", "-p", "forge-bench", "--"]
        );
    }

    #[test]
    fn resolves_workspace_root_containing_forge_bench() -> Result<()> {
        let root = resolve_bench_workspace_root()?;
        assert!(looks_like_bench_workspace(&root));
        assert!(find_bench_workspace_root_from(&root.join("tools").join("forge-cli")).is_some());
        Ok(())
    }
}
