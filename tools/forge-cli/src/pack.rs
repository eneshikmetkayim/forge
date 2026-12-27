//! `forge pack` and `forge sbom` command planning, workspace discovery,
//! invocation of `tools/forge-pack` (`forge-pack stage` / `forge-pack sbom`),
//! and structured release bundle / SPDX 2.3 SBOM report forwarding.

use core::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use forge_foundation::{ForgeError, Result, WorkspaceInfo};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cli::{PackCliOptions, SbomCliOptions};

/// Default portable release bundle package name when `--name` is omitted.
pub const DEFAULT_PACK_NAME: &str = "forge-win11-x64";

/// Default relative output directory under the workspace root when `--output-dir` is omitted.
pub const DEFAULT_PACK_OUTPUT_DIR: &str = "dist";

/// Default license file name resolved from the FORGE workspace root when `--license-file` is omitted.
pub const DEFAULT_LICENSE_FILE: &str = "LICENSE";

/// Default third-party notices file name resolved from the FORGE workspace root when
/// `--third-party-notices` is omitted.
pub const DEFAULT_THIRD_PARTY_NOTICES_FILE: &str = "THIRD_PARTY_NOTICES.txt";

const DEFAULT_FORGE_BINARY_NAME: &str = if cfg!(windows) { "forge.exe" } else { "forge" };

/// Pure, testable execution plan for a `forge pack` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackCommandPlan {
    /// Toolchain executable (`"cargo"`).
    pub program: String,
    /// Arguments passed to [`Self::program`].
    pub args: Vec<String>,
    /// FORGE workspace root where `tools/forge-pack` resides.
    pub working_dir: PathBuf,
}

impl PackCommandPlan {
    /// Returns the full command line (`[program, arg1, ...]`) for structured reporting.
    pub fn command_line(&self) -> Vec<String> {
        let mut cmd = Vec::with_capacity(self.args.len() + 1);
        cmd.push(self.program.clone());
        cmd.extend(self.args.iter().cloned());
        cmd
    }
}

/// Structured machine-readable output of `forge pack [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackReport {
    /// Resolved FORGE workspace root containing `tools/forge-pack`.
    pub workspace_root: String,
    /// Exact Cargo invocation executed.
    pub command: Vec<String>,
    /// Whether release staging and self-verification succeeded (`exit_code == 0`).
    pub success: bool,
    /// Exit code returned by `cargo run -p forge-pack -- stage ...`.
    pub exit_code: i32,
    /// Parsed `StageReleaseReport` JSON payload emitted by `forge-pack stage --json`,
    /// when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<Value>,
    /// Captured stdout from `forge-pack`.
    pub stdout: String,
    /// Captured stderr from Cargo / `forge-pack`.
    pub stderr: String,
}

/// Returns `true` when `dir` looks like a FORGE workspace containing
/// `Cargo.toml` and `tools/forge-pack/Cargo.toml`.
pub fn looks_like_pack_workspace(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file()
        && dir
            .join("tools")
            .join("forge-pack")
            .join("Cargo.toml")
            .is_file()
}

/// Walks upwards from `start` to locate the FORGE workspace root containing
/// `tools/forge-pack`.
pub fn find_pack_workspace_root_from(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    while let Some(dir) = current {
        if looks_like_pack_workspace(dir) {
            return fs::canonicalize(dir)
                .ok()
                .or_else(|| Some(dir.to_path_buf()));
        }
        current = dir.parent();
    }
    None
}

/// Locates the FORGE workspace root containing `tools/forge-pack` from the
/// current working directory or the `forge` executable path.
///
/// # Errors
///
/// Returns a structured [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`]
/// if no FORGE workspace containing `tools/forge-pack` can be located.
pub fn resolve_pack_workspace_root() -> Result<PathBuf> {
    if let Ok(cwd) = std::env::current_dir()
        && let Some(found) = find_pack_workspace_root_from(&cwd)
    {
        return Ok(found);
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(found) = find_pack_workspace_root_from(&exe)
    {
        return Ok(found);
    }

    Err(ForgeError::tooling(
        787,
        "could not locate FORGE workspace root containing tools/forge-pack",
    )
    .with_context("run `forge pack` from inside the FORGE repository workspace"))
}

/// Builds a deterministic, testable [`PackCommandPlan`] invoking
/// `cargo run -p forge-pack -- stage ...` without spawning any subprocesses.
///
/// When `--license-file` or `--third-party-notices` are omitted in `options`, they
/// automatically default to `<workspace_root>/LICENSE` and
/// `<workspace_root>/THIRD_PARTY_NOTICES.txt`.
pub fn plan_pack_command(workspace_root: &Path, options: &PackCliOptions) -> PackCommandPlan {
    let mut args = vec![
        String::from("run"),
        String::from("-p"),
        String::from("forge-pack"),
        String::from("--"),
        String::from("stage"),
    ];

    if options.binaries.is_empty() {
        let default_binary = workspace_root
            .join("target")
            .join("debug")
            .join(DEFAULT_FORGE_BINARY_NAME);
        args.push(String::from("--binary"));
        args.push(default_binary.display().to_string());
    } else {
        for binary in &options.binaries {
            args.push(String::from("--binary"));
            args.push(binary.display().to_string());
        }
    }

    let output_dir = options
        .output_dir
        .clone()
        .unwrap_or_else(|| workspace_root.join(DEFAULT_PACK_OUTPUT_DIR));
    args.push(String::from("--output-dir"));
    args.push(output_dir.display().to_string());

    let name = options
        .name
        .as_deref()
        .unwrap_or(DEFAULT_PACK_NAME)
        .to_owned();
    args.push(String::from("--name"));
    args.push(name);

    let version = options
        .version
        .clone()
        .unwrap_or_else(|| WorkspaceInfo::current().workspace_version().to_owned());
    args.push(String::from("--version"));
    args.push(version);

    let license_file = options
        .license_file
        .clone()
        .unwrap_or_else(|| workspace_root.join(DEFAULT_LICENSE_FILE));
    args.push(String::from("--license-file"));
    args.push(license_file.display().to_string());

    let third_party_notices = options
        .third_party_notices
        .clone()
        .unwrap_or_else(|| workspace_root.join(DEFAULT_THIRD_PARTY_NOTICES_FILE));
    args.push(String::from("--third-party-notices"));
    args.push(third_party_notices.display().to_string());

    if let Some(publisher) = &options.msix_publisher {
        args.push(String::from("--msix-publisher"));
        args.push(publisher.clone());
    }
    if let Some(msix_name) = &options.msix_name {
        args.push(String::from("--msix-name"));
        args.push(msix_name.clone());
    }
    if options.with_sbom {
        args.push(String::from("--with-sbom"));
    }
    if let Some(sbom_ws) = &options.sbom_workspace_root {
        args.push(String::from("--sbom-workspace"));
        args.push(sbom_ws.display().to_string());
    }
    if let Some(ts) = &options.sbom_deterministic_timestamp {
        args.push(String::from("--deterministic-timestamp"));
        args.push(ts.clone());
    }
    if options.json {
        args.push(String::from("--json"));
    }

    PackCommandPlan {
        program: String::from("cargo"),
        args,
        working_dir: workspace_root.to_path_buf(),
    }
}

/// Pure, testable execution plan for a `forge sbom` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomCommandPlan {
    /// Toolchain executable (`"cargo"`).
    pub program: String,
    /// Arguments passed to [`Self::program`].
    pub args: Vec<String>,
    /// FORGE workspace root where `tools/forge-pack` resides.
    pub working_dir: PathBuf,
}

impl SbomCommandPlan {
    /// Returns the full command line (`[program, arg1, ...]`) for structured reporting.
    pub fn command_line(&self) -> Vec<String> {
        let mut cmd = Vec::with_capacity(self.args.len() + 1);
        cmd.push(self.program.clone());
        cmd.extend(self.args.iter().cloned());
        cmd
    }
}

/// Structured machine-readable output of `forge sbom [--out <path>] [--deterministic-timestamp <iso>] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomReport {
    /// Resolved FORGE workspace root containing `tools/forge-pack`.
    pub workspace_root: String,
    /// Exact Cargo invocation executed.
    pub command: Vec<String>,
    /// Whether SPDX 2.3 SBOM generation succeeded (`exit_code == 0`).
    pub success: bool,
    /// Exit code returned by `cargo run -p forge-pack -- sbom ...`.
    pub exit_code: i32,
    /// Output file path written when `--out` was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    /// Parsed JSON payload emitted by `forge-pack sbom` (either the SPDX 2.3
    /// document or the `--out --json` write summary), when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom: Option<Value>,
    /// Captured stdout from `forge-pack sbom`.
    pub stdout: String,
    /// Captured stderr from Cargo / `forge-pack`.
    pub stderr: String,
}

/// Builds a deterministic, testable [`SbomCommandPlan`] invoking
/// `cargo run -p forge-pack -- sbom ...` without spawning any subprocesses.
pub fn plan_sbom_command(workspace_root: &Path, options: &SbomCliOptions) -> SbomCommandPlan {
    let target_workspace = options.workspace.as_deref().unwrap_or(workspace_root);
    let mut args = vec![
        String::from("run"),
        String::from("-p"),
        String::from("forge-pack"),
        String::from("--"),
        String::from("sbom"),
        String::from("--workspace"),
        target_workspace.display().to_string(),
    ];

    if let Some(out) = &options.out {
        args.push(String::from("--out"));
        args.push(out.display().to_string());
    }
    if let Some(ts) = &options.deterministic_timestamp {
        args.push(String::from("--deterministic-timestamp"));
        args.push(ts.clone());
    }
    if options.json {
        args.push(String::from("--json"));
    }

    SbomCommandPlan {
        program: String::from("cargo"),
        args,
        working_dir: workspace_root.to_path_buf(),
    }
}

fn absolutize_from_cwd(cwd: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

/// Locates `tools/forge-pack`, resolves any caller-relative paths against the
/// current directory, executes the planned `forge-pack stage` command, and
/// returns a structured [`PackReport`].
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if the workspace cannot be located or if
/// spawning `cargo` fails.
pub fn run_pack(options: &PackCliOptions) -> Result<PackReport> {
    let workspace_root = resolve_pack_workspace_root()?;
    let cwd = std::env::current_dir().unwrap_or_else(|_| workspace_root.clone());

    let mut resolved = options.clone();
    if resolved.binaries.is_empty() {
        if let Ok(exe) = std::env::current_exe()
            && exe.is_file()
        {
            resolved.binaries.push(exe);
        }
    } else {
        resolved.binaries = resolved
            .binaries
            .iter()
            .map(|p| absolutize_from_cwd(&cwd, p))
            .collect();
    }
    resolved.output_dir = resolved
        .output_dir
        .as_deref()
        .map(|p| absolutize_from_cwd(&cwd, p));
    resolved.license_file = resolved
        .license_file
        .as_deref()
        .map(|p| absolutize_from_cwd(&cwd, p));
    resolved.third_party_notices = resolved
        .third_party_notices
        .as_deref()
        .map(|p| absolutize_from_cwd(&cwd, p));
    resolved.sbom_workspace_root = resolved
        .sbom_workspace_root
        .as_deref()
        .map(|p| absolutize_from_cwd(&cwd, p));

    let plan = plan_pack_command(&workspace_root, &resolved);

    let output = Command::new(&plan.program)
        .args(&plan.args)
        .current_dir(&plan.working_dir)
        .output()
        .map_err(|err| {
            ForgeError::tooling(788, "failed to launch `cargo` for `forge pack`")
                .with_context(plan.working_dir.display().to_string())
                .with_source(err)
        })?;

    let exit_code = output.status.code().unwrap_or(1);
    let success = output.status.success();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let release = if options.json && success {
        serde_json::from_str::<Value>(&stdout).ok()
    } else {
        None
    };

    Ok(PackReport {
        workspace_root: workspace_root.display().to_string(),
        command: plan.command_line(),
        success,
        exit_code,
        release,
        stdout,
        stderr,
    })
}

/// Formats a [`PackReport`] for human-readable terminal output.
pub fn format_pack_text(report: &PackReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Pack ===");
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

/// Locates `tools/forge-pack`, resolves any caller-relative paths against the
/// current directory, executes `forge-pack sbom`, and returns a structured [`SbomReport`].
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if the workspace cannot be located or if
/// spawning `cargo` fails.
pub fn run_sbom(options: &SbomCliOptions) -> Result<SbomReport> {
    let workspace_root = resolve_pack_workspace_root()?;
    let cwd = std::env::current_dir().unwrap_or_else(|_| workspace_root.clone());

    let mut resolved = options.clone();
    resolved.out = resolved
        .out
        .as_deref()
        .map(|p| absolutize_from_cwd(&cwd, p));
    resolved.workspace = resolved
        .workspace
        .as_deref()
        .map(|p| absolutize_from_cwd(&cwd, p));

    let plan = plan_sbom_command(&workspace_root, &resolved);

    let output = Command::new(&plan.program)
        .args(&plan.args)
        .current_dir(&plan.working_dir)
        .output()
        .map_err(|err| {
            ForgeError::tooling(789, "failed to launch `cargo` for `forge sbom`")
                .with_context(plan.working_dir.display().to_string())
                .with_source(err)
        })?;

    let exit_code = output.status.code().unwrap_or(1);
    let success = output.status.success();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let sbom = if success && (options.json || options.out.is_none()) {
        serde_json::from_str::<Value>(&stdout).ok()
    } else {
        None
    };

    Ok(SbomReport {
        workspace_root: workspace_root.display().to_string(),
        command: plan.command_line(),
        success,
        exit_code,
        output_path: resolved.out.map(|p| p.display().to_string()),
        sbom,
        stdout,
        stderr,
    })
}

/// Formats an [`SbomReport`] for human-readable terminal output.
///
/// When `--out` is omitted and generation succeeds, returns the raw SPDX 2.3 JSON
/// document emitted by `forge-pack sbom` so callers can pipe `forge sbom` directly.
pub fn format_sbom_text(report: &SbomReport) -> String {
    if report.success && report.output_path.is_none() {
        return report.stdout.clone();
    }

    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE SBOM ===");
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
    fn plans_pack_command_with_workspace_defaults_for_license_and_notices() {
        let root = PathBuf::from("C:/workspace/forge");
        let plan = plan_pack_command(&root, &PackCliOptions::default());

        assert_eq!(plan.program, "cargo");
        assert_eq!(plan.working_dir, root);
        assert_eq!(
            plan.args,
            vec![
                "run",
                "-p",
                "forge-pack",
                "--",
                "stage",
                "--binary",
                &root
                    .join("target")
                    .join("debug")
                    .join(DEFAULT_FORGE_BINARY_NAME)
                    .display()
                    .to_string(),
                "--output-dir",
                &root.join("dist").display().to_string(),
                "--name",
                DEFAULT_PACK_NAME,
                "--version",
                WorkspaceInfo::current().workspace_version(),
                "--license-file",
                &root.join("LICENSE").display().to_string(),
                "--third-party-notices",
                &root.join("THIRD_PARTY_NOTICES.txt").display().to_string(),
            ]
        );
    }

    #[test]
    fn plans_pack_command_with_all_explicit_flags_and_msix() {
        let root = PathBuf::from("C:/workspace/forge");
        let opts = PackCliOptions {
            binaries: vec![PathBuf::from("C:/bin/forge.exe")],
            output_dir: Some(PathBuf::from("C:/out/release")),
            name: Some(String::from("forge-custom")),
            version: Some(String::from("1.2.3")),
            license_file: Some(PathBuf::from("C:/custom/LICENSE")),
            third_party_notices: Some(PathBuf::from("C:/custom/THIRD_PARTY_NOTICES.txt")),
            msix_publisher: Some(String::from("CN=FORGE Publisher")),
            msix_name: Some(String::from("Forge.Desktop")),
            with_sbom: true,
            sbom_workspace_root: Some(PathBuf::from("C:/workspace/forge")),
            sbom_deterministic_timestamp: Some(String::from("2026-06-01T00:00:00Z")),
            json: true,
        };
        let plan = plan_pack_command(&root, &opts);
        assert_eq!(plan.program, "cargo");
        assert_eq!(
            plan.args,
            vec![
                "run",
                "-p",
                "forge-pack",
                "--",
                "stage",
                "--binary",
                "C:/bin/forge.exe",
                "--output-dir",
                "C:/out/release",
                "--name",
                "forge-custom",
                "--version",
                "1.2.3",
                "--license-file",
                "C:/custom/LICENSE",
                "--third-party-notices",
                "C:/custom/THIRD_PARTY_NOTICES.txt",
                "--msix-publisher",
                "CN=FORGE Publisher",
                "--msix-name",
                "Forge.Desktop",
                "--with-sbom",
                "--sbom-workspace",
                "C:/workspace/forge",
                "--deterministic-timestamp",
                "2026-06-01T00:00:00Z",
                "--json",
            ]
        );
        assert_eq!(plan.command_line()[0], "cargo");
    }

    #[test]
    fn plans_sbom_command_with_defaults_and_explicit_flags() {
        let root = PathBuf::from("C:/workspace/forge");
        let default_plan = plan_sbom_command(&root, &SbomCliOptions::default());
        assert_eq!(default_plan.program, "cargo");
        assert_eq!(default_plan.working_dir, root);
        assert_eq!(
            default_plan.args,
            vec![
                "run",
                "-p",
                "forge-pack",
                "--",
                "sbom",
                "--workspace",
                "C:/workspace/forge",
            ]
        );

        let opts = SbomCliOptions {
            out: Some(PathBuf::from("C:/out/sbom.spdx.json")),
            deterministic_timestamp: Some(String::from("2026-06-01T00:00:00Z")),
            workspace: Some(PathBuf::from("C:/custom/ws")),
            json: true,
        };
        let plan = plan_sbom_command(&root, &opts);
        assert_eq!(
            plan.args,
            vec![
                "run",
                "-p",
                "forge-pack",
                "--",
                "sbom",
                "--workspace",
                "C:/custom/ws",
                "--out",
                "C:/out/sbom.spdx.json",
                "--deterministic-timestamp",
                "2026-06-01T00:00:00Z",
                "--json",
            ]
        );
        assert_eq!(plan.command_line()[0], "cargo");
    }

    #[test]
    fn resolves_workspace_root_containing_forge_pack() -> Result<()> {
        let root = resolve_pack_workspace_root()?;
        assert!(looks_like_pack_workspace(&root));
        assert!(find_pack_workspace_root_from(&root.join("tools").join("forge-cli")).is_some());
        Ok(())
    }
}
