//! Unified `forge build` and `forge test` project detection, command planning,
//! execution, and structured reporting for Rust-native (`Cargo.toml`) and
//! managed `.NET` (`*.csproj`) projects.

use core::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use forge_foundation::{ExecutionPlane, ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::cli::{BuildCliOptions, CheckCliOptions, TestCliOptions};
use crate::manifest::{
    ForgeManifest, ManifestDiagnostic, ManifestProjectKind, parse_manifest_detailed,
};

/// Auto-detected project ecosystem for `forge build` and `forge test`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectKind {
    /// Rust-native Cargo project (`Cargo.toml`).
    RustNative,
    /// Managed `.NET` C# project (`*.csproj`).
    ManagedDotnet,
}

impl ProjectKind {
    /// Returns the canonical kebab-case identifier (`"rust-native"` or `"managed-dotnet"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RustNative => "rust-native",
            Self::ManagedDotnet => "managed-dotnet",
        }
    }

    /// Returns the FORGE [`ExecutionPlane`] targeted by this project kind.
    pub const fn execution_plane(self) -> ExecutionPlane {
        match self {
            Self::RustNative => ExecutionPlane::RustNative,
            Self::ManagedDotnet => ExecutionPlane::ForgeClr,
        }
    }
}

/// Supported developer workflow action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkflowAction {
    /// Compile project artifacts (`cargo build` or `dotnet build`).
    Build,
    /// Run project test suite (`cargo test` or `dotnet test`).
    Test,
}

impl WorkflowAction {
    /// Returns the canonical lowercase action name (`"build"` or `"test"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Test => "test",
        }
    }
}

/// Result of inspecting a directory to determine its project kind and manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedProject {
    /// Auto-detected project kind.
    pub kind: ProjectKind,
    /// Target FORGE execution plane.
    pub execution_plane: ExecutionPlane,
    /// Directory containing the project manifest.
    pub root_dir: PathBuf,
    /// Manifest path (`Cargo.toml` or `*.csproj`).
    pub manifest_path: PathBuf,
    /// Inferred project or package name.
    pub project_name: String,
}

/// Pure, testable execution plan for a `forge build` or `forge test` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowCommandPlan {
    /// Action being planned (`build` or `test`).
    pub action: WorkflowAction,
    /// Toolchain executable (`"cargo"` or `"dotnet"`).
    pub program: String,
    /// Arguments passed to [`Self::program`].
    pub args: Vec<String>,
    /// Working directory where [`Self::program`] executes.
    pub working_dir: PathBuf,
    /// Profile label (`"debug"` or `"release"`).
    pub profile: String,
}

impl WorkflowCommandPlan {
    /// Returns the full command line (`[program, arg1, ...]`) for structured reporting.
    pub fn command_line(&self) -> Vec<String> {
        let mut cmd = Vec::with_capacity(self.args.len() + 1);
        cmd.push(self.program.clone());
        cmd.extend(self.args.iter().cloned());
        cmd
    }
}

/// Structured machine-readable output of `forge build [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildReport {
    /// Auto-detected project kind (`rust-native` or `managed-dotnet`).
    pub project_kind: ProjectKind,
    /// Target FORGE execution plane.
    pub execution_plane: ExecutionPlane,
    /// Inferred project or package name.
    pub project_name: String,
    /// Project directory that was built.
    pub project_dir: String,
    /// Manifest path (`Cargo.toml` or `*.csproj`).
    pub manifest_path: String,
    /// Build profile (`"debug"` or `"release"`).
    pub profile: String,
    /// Exact toolchain command executed.
    pub command: Vec<String>,
    /// Whether the build succeeded (`exit_code == 0`).
    pub success: bool,
    /// Exit code returned by the underlying build toolchain.
    pub exit_code: i32,
    /// Discovered build artifact paths.
    pub artifacts: Vec<String>,
    /// Captured stdout from the build toolchain.
    pub stdout: String,
    /// Captured stderr from the build toolchain.
    pub stderr: String,
}

/// Structured machine-readable output of `forge test [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestReport {
    /// Auto-detected project kind (`rust-native` or `managed-dotnet`).
    pub project_kind: ProjectKind,
    /// Target FORGE execution plane.
    pub execution_plane: ExecutionPlane,
    /// Inferred project or package name.
    pub project_name: String,
    /// Project directory whose tests were executed.
    pub project_dir: String,
    /// Manifest path (`Cargo.toml` or `*.csproj`).
    pub manifest_path: String,
    /// Build/test profile (`"debug"` or `"release"`).
    pub profile: String,
    /// Exact toolchain command executed.
    pub command: Vec<String>,
    /// Whether the test run succeeded (`exit_code == 0`).
    pub success: bool,
    /// Exit code returned by the underlying test runner.
    pub exit_code: i32,
    /// Concise test outcome summary extracted from runner output.
    pub summary: String,
    /// Captured stdout from the test runner.
    pub stdout: String,
    /// Captured stderr from the test runner.
    pub stderr: String,
}

/// Pure, testable single-step plan executed by `forge check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckStepPlan {
    /// Step identifier (for example `"fmt"`, `"clippy"`, or `"dotnet-build"`).
    pub name: String,
    /// Toolchain executable (`"cargo"` or `"dotnet"`).
    pub program: String,
    /// Arguments passed to [`Self::program`].
    pub args: Vec<String>,
    /// Working directory where [`Self::program`] executes.
    pub working_dir: PathBuf,
}

impl CheckStepPlan {
    /// Returns the full command line (`[program, arg1, ...]`) for structured reporting.
    pub fn command_line(&self) -> Vec<String> {
        let mut cmd = Vec::with_capacity(self.args.len() + 1);
        cmd.push(self.program.clone());
        cmd.extend(self.args.iter().cloned());
        cmd
    }
}

/// Per-step result recorded inside [`CheckReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckStepReport {
    /// Step identifier (for example `"fmt"`, `"clippy"`, or `"dotnet-build"`).
    pub name: String,
    /// Exact toolchain command executed.
    pub command: Vec<String>,
    /// Whether this check step succeeded (`exit_code == 0`).
    pub success: bool,
    /// Exit code returned by the underlying tool.
    pub exit_code: i32,
    /// Captured stdout from the check tool.
    pub stdout: String,
    /// Captured stderr from the check tool.
    pub stderr: String,
}

/// Structured machine-readable output of `forge check [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    /// Auto-detected project kind (`rust-native` or `managed-dotnet`).
    pub project_kind: ProjectKind,
    /// Target FORGE execution plane.
    pub execution_plane: ExecutionPlane,
    /// Inferred project or package name.
    pub project_name: String,
    /// Project directory that was checked.
    pub project_dir: String,
    /// Manifest path (`Cargo.toml`, `*.csproj`, or `forge.toml`).
    pub manifest_path: String,
    /// Whether every check step succeeded.
    pub success: bool,
    /// Overall exit code (`0` if all steps succeeded, otherwise the first non-zero exit code).
    pub exit_code: i32,
    /// Structured line-numbered validation errors when `forge.toml` is present and malformed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifest_errors: Vec<ManifestDiagnostic>,
    /// Individual step execution outcomes in order.
    pub steps: Vec<CheckStepReport>,
}

/// Inspects `dir` and auto-detects whether it is a Rust-native (`Cargo.toml`) or
/// managed `.NET` (`*.csproj`) project.
///
/// # Errors
///
/// Returns a structured [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if
/// `dir` does not exist, is not a directory, contains both `Cargo.toml` and `.csproj`,
/// contains multiple `.csproj` files, or contains no recognized project manifest.
pub fn detect_project(dir: &Path) -> Result<DetectedProject> {
    if !dir.exists() {
        return Err(ForgeError::tooling(770, "project directory does not exist")
            .with_context(dir.display().to_string()));
    }
    if !dir.is_dir() {
        return Err(ForgeError::tooling(771, "project path must be a directory")
            .with_context(dir.display().to_string()));
    }

    let cargo_toml = dir.join("Cargo.toml");
    let has_cargo = cargo_toml.is_file();
    let csproj_files = find_csproj_files(dir)?;

    if has_cargo && !csproj_files.is_empty() {
        return Err(ForgeError::tooling(
            772,
            "ambiguous project directory contains both Cargo.toml and .csproj manifests",
        )
        .with_context(dir.display().to_string()));
    }

    if has_cargo {
        let project_name = infer_cargo_package_name(&cargo_toml, dir);
        return Ok(DetectedProject {
            kind: ProjectKind::RustNative,
            execution_plane: ExecutionPlane::RustNative,
            root_dir: dir.to_path_buf(),
            manifest_path: cargo_toml,
            project_name,
        });
    }

    match csproj_files.as_slice() {
        [] => Err(ForgeError::tooling(
            774,
            "unknown project directory: expected Cargo.toml (Rust-native) or *.csproj (Managed .NET)",
        )
        .with_context(dir.display().to_string())),
        [manifest] => {
            let project_name = infer_csproj_assembly_name(manifest);
            Ok(DetectedProject {
                kind: ProjectKind::ManagedDotnet,
                execution_plane: ExecutionPlane::ForgeClr,
                root_dir: dir.to_path_buf(),
                manifest_path: manifest.clone(),
                project_name,
            })
        }
        _ => Err(ForgeError::tooling(
            773,
            "multiple .csproj files found in directory; specify a single-project directory",
        )
        .with_context(dir.display().to_string())),
    }
}

fn find_csproj_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = fs::read_dir(dir).map_err(|err| {
        ForgeError::tooling(775, "failed to read project directory")
            .with_context(dir.display().to_string())
            .with_source(err)
    })?;

    let mut found = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            ForgeError::tooling(775, "failed to enumerate project directory entries")
                .with_context(dir.display().to_string())
                .with_source(err)
        })?;
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("csproj"))
        {
            found.push(path);
        }
    }
    found.sort();
    Ok(found)
}

fn infer_cargo_package_name(cargo_toml: &Path, dir: &Path) -> String {
    if let Ok(content) = fs::read_to_string(cargo_toml) {
        let mut in_package_section = false;
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.starts_with('[') {
                in_package_section = line == "[package]";
                continue;
            }
            if in_package_section
                && let Some(rest) = line.strip_prefix("name")
                && let Some((_, val)) = rest.split_once('=')
            {
                let trimmed = val.trim().trim_matches('"').trim_matches('\'');
                if !trimmed.is_empty() {
                    return trimmed.to_owned();
                }
            }
        }
    }

    dir.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map_or_else(|| String::from("workspace"), ToOwned::to_owned)
}

fn infer_csproj_assembly_name(csproj: &Path) -> String {
    if let Ok(content) = fs::read_to_string(csproj)
        && let Some(start) = content.find("<AssemblyName>")
    {
        let after = &content[start + "<AssemblyName>".len()..];
        if let Some(end) = after.find("</AssemblyName>") {
            let name = after[..end].trim();
            if !name.is_empty() {
                return name.to_owned();
            }
        }
    }

    csproj
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map_or_else(|| String::from("ManagedApp"), ToOwned::to_owned)
}

/// Builds a deterministic, testable [`WorkflowCommandPlan`] for `project` without
/// spawning any external subprocesses.
pub fn plan_workflow_command(
    project: &DetectedProject,
    action: WorkflowAction,
    release: bool,
) -> WorkflowCommandPlan {
    let profile = if release {
        String::from("release")
    } else {
        String::from("debug")
    };

    match project.kind {
        ProjectKind::RustNative => {
            let mut args = vec![String::from(action.as_str())];
            if release {
                args.push(String::from("--release"));
            }
            WorkflowCommandPlan {
                action,
                program: String::from("cargo"),
                args,
                working_dir: project.root_dir.clone(),
                profile,
            }
        }
        ProjectKind::ManagedDotnet => {
            let config = if release { "Release" } else { "Debug" };
            let manifest_arg = project.manifest_path.file_name().map_or_else(
                || project.manifest_path.display().to_string(),
                |name| name.to_string_lossy().into_owned(),
            );
            let args = vec![
                String::from(action.as_str()),
                manifest_arg,
                String::from("-c"),
                String::from(config),
                String::from("--nologo"),
                String::from("-p:RestoreIgnoreFailedSources=true"),
            ];
            WorkflowCommandPlan {
                action,
                program: String::from("dotnet"),
                args,
                working_dir: project.root_dir.clone(),
                profile,
            }
        }
    }
}

/// Plans the deterministic sequence of `forge check` steps for `project` without
/// spawning any external subprocesses.
pub fn plan_check_commands(project: &DetectedProject) -> Vec<CheckStepPlan> {
    match project.kind {
        ProjectKind::RustNative => vec![
            CheckStepPlan {
                name: String::from("fmt"),
                program: String::from("cargo"),
                args: vec![String::from("fmt"), String::from("--check")],
                working_dir: project.root_dir.clone(),
            },
            CheckStepPlan {
                name: String::from("clippy"),
                program: String::from("cargo"),
                args: vec![
                    String::from("clippy"),
                    String::from("--all-targets"),
                    String::from("--"),
                    String::from("-D"),
                    String::from("warnings"),
                ],
                working_dir: project.root_dir.clone(),
            },
        ],
        ProjectKind::ManagedDotnet => {
            let manifest_arg = project.manifest_path.file_name().map_or_else(
                || project.manifest_path.display().to_string(),
                |name| name.to_string_lossy().into_owned(),
            );
            vec![CheckStepPlan {
                name: String::from("dotnet-build"),
                program: String::from("dotnet"),
                args: vec![
                    String::from("build"),
                    manifest_arg,
                    String::from("--no-incremental"),
                    String::from("--warnaserror"),
                    String::from("--nologo"),
                    String::from("-p:RestoreIgnoreFailedSources=true"),
                ],
                working_dir: project.root_dir.clone(),
            }]
        }
    }
}

/// Detects the project at `options.path`, validates `forge.toml` when present (returning
/// structured line-numbered diagnostics on malformed manifests), executes every planned
/// verification step (`cargo fmt --check` + `cargo clippy --all-targets -- -D warnings` for
/// Rust-native, or `dotnet build --no-incremental --warnaserror` for managed `.NET`), and
/// returns a structured [`CheckReport`].
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if project detection fails (and no `forge.toml` is
/// present) or a check toolchain executable (`cargo` or `dotnet`) cannot be spawned.
pub fn run_check(options: &CheckCliOptions) -> Result<CheckReport> {
    let forge_toml_path = options.path.join("forge.toml");
    let has_forge_toml = forge_toml_path.is_file();
    let detected = detect_project(&options.path);

    let (manifest_step, manifest_errors, parsed_manifest) = if has_forge_toml {
        let (step, errors, parsed) = validate_forge_toml_step(&forge_toml_path)?;
        (Some(step), errors, parsed)
    } else {
        (None, Vec::new(), None)
    };

    let project = match detected {
        Ok(proj) => proj,
        Err(err) => {
            if let Some(step) = manifest_step {
                let (project_kind, execution_plane, project_name) =
                    manifest_fallback_identity(parsed_manifest.as_ref(), &options.path);
                let success = step.success;
                let exit_code = step.exit_code;
                return Ok(CheckReport {
                    project_kind,
                    execution_plane,
                    project_name,
                    project_dir: options.path.display().to_string(),
                    manifest_path: forge_toml_path.display().to_string(),
                    success,
                    exit_code,
                    manifest_errors,
                    steps: vec![step],
                });
            }
            return Err(err);
        }
    };

    let mut steps = Vec::new();
    if let Some(step) = manifest_step {
        let manifest_ok = step.success;
        steps.push(step);
        if !manifest_ok {
            return Ok(CheckReport {
                project_kind: project.kind,
                execution_plane: project.execution_plane,
                project_name: project.project_name,
                project_dir: project.root_dir.display().to_string(),
                manifest_path: project.manifest_path.display().to_string(),
                success: false,
                exit_code: 1,
                manifest_errors,
                steps,
            });
        }
    }

    let plans = plan_check_commands(&project);
    for plan in &plans {
        let output = Command::new(&plan.program)
            .args(&plan.args)
            .current_dir(&plan.working_dir)
            .output()
            .map_err(|err| {
                ForgeError::tooling(
                    777,
                    format!(
                        "failed to launch `{}` for `forge check` step `{}`",
                        plan.program, plan.name
                    ),
                )
                .with_context(plan.working_dir.display().to_string())
                .with_source(err)
            })?;

        let exit_code = output.status.code().unwrap_or(1);
        let success = output.status.success();
        steps.push(CheckStepReport {
            name: plan.name.clone(),
            command: plan.command_line(),
            success,
            exit_code,
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }

    let success = steps.iter().all(|step| step.success);
    let exit_code = steps
        .iter()
        .find(|step| !step.success)
        .map_or(0, |step| step.exit_code);

    Ok(CheckReport {
        project_kind: project.kind,
        execution_plane: project.execution_plane,
        project_name: project.project_name,
        project_dir: project.root_dir.display().to_string(),
        manifest_path: project.manifest_path.display().to_string(),
        success,
        exit_code,
        manifest_errors,
        steps,
    })
}

fn validate_forge_toml_step(
    forge_toml_path: &Path,
) -> Result<(
    CheckStepReport,
    Vec<ManifestDiagnostic>,
    Option<ForgeManifest>,
)> {
    let content = fs::read_to_string(forge_toml_path).map_err(|err| {
        ForgeError::tooling(778, "failed to read forge.toml during `forge check`")
            .with_context(forge_toml_path.display().to_string())
            .with_source(err)
    })?;

    let command = vec![
        String::from("forge"),
        String::from("manifest-validate"),
        forge_toml_path.display().to_string(),
    ];

    match parse_manifest_detailed(&content) {
        Ok(manifest) => Ok((
            CheckStepReport {
                name: String::from("forge-manifest"),
                command,
                success: true,
                exit_code: 0,
                stdout: format!(
                    "forge.toml valid: project={} kind={} tier={}\n",
                    manifest.project.name,
                    manifest.project.kind.as_str(),
                    manifest.runtime.tier.as_str()
                ),
                stderr: String::new(),
            },
            Vec::new(),
            Some(manifest),
        )),
        Err(diagnostics) => {
            let mut stderr = String::new();
            for diag in &diagnostics {
                let _ = writeln!(stderr, "forge.toml:{}: {}", diag.line, diag.message);
            }
            Ok((
                CheckStepReport {
                    name: String::from("forge-manifest"),
                    command,
                    success: false,
                    exit_code: 1,
                    stdout: String::new(),
                    stderr,
                },
                diagnostics,
                None,
            ))
        }
    }
}

fn manifest_fallback_identity(
    manifest: Option<&ForgeManifest>,
    dir: &Path,
) -> (ProjectKind, ExecutionPlane, String) {
    if let Some(m) = manifest {
        let kind = match m.project.kind {
            ManifestProjectKind::ManagedConsole => ProjectKind::ManagedDotnet,
            ManifestProjectKind::NativeWeb
            | ManifestProjectKind::NativeService
            | ManifestProjectKind::DesktopApp
            | ManifestProjectKind::CliTool => ProjectKind::RustNative,
        };
        return (kind, kind.execution_plane(), m.project.name.clone());
    }
    let fallback_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map_or_else(|| String::from("unknown"), ToOwned::to_owned);
    (
        ProjectKind::RustNative,
        ExecutionPlane::RustNative,
        fallback_name,
    )
}

/// Formats a [`CheckReport`] for human-readable terminal output.
pub fn format_check_text(report: &CheckReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Check ===");
    let _ = writeln!(
        out,
        "{:<18} {} ({} / {})",
        "Project:",
        report.project_name,
        report.project_kind.as_str(),
        report.execution_plane.as_str()
    );
    let _ = writeln!(out, "{:<18} {}", "Directory:", report.project_dir);
    let _ = writeln!(
        out,
        "{:<18} {} (exit code {})",
        "Status:",
        if report.success { "PASSED" } else { "FAILED" },
        report.exit_code
    );
    let _ = writeln!(out, "Steps:");
    for step in &report.steps {
        let _ = writeln!(
            out,
            "  - {:<14} {} (exit code {}) — {}",
            step.name,
            if step.success { "PASSED" } else { "FAILED" },
            step.exit_code,
            step.command.join(" ")
        );
        if !step.success && !step.stderr.trim().is_empty() {
            let _ = writeln!(out, "    stderr: {}", step.stderr.trim());
        }
    }
    out
}

/// Detects the project at `options.path`, executes the native or managed build, and
/// returns a structured [`BuildReport`].
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if project detection fails or the underlying
/// toolchain executable (`cargo` or `dotnet`) cannot be spawned.
pub fn run_build(options: &BuildCliOptions) -> Result<BuildReport> {
    let project = detect_project(&options.path)?;
    let plan = plan_workflow_command(&project, WorkflowAction::Build, options.release);
    let output = execute_plan(&plan)?;
    let exit_code = output.status.code().unwrap_or(1);
    let success = output.status.success();
    let artifacts = if success {
        discover_build_artifacts(&project, options.release)
    } else {
        Vec::new()
    };

    Ok(BuildReport {
        project_kind: project.kind,
        execution_plane: project.execution_plane,
        project_name: project.project_name,
        project_dir: project.root_dir.display().to_string(),
        manifest_path: project.manifest_path.display().to_string(),
        profile: plan.profile.clone(),
        command: plan.command_line(),
        success,
        exit_code,
        artifacts,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// Detects the project at `options.path`, executes its native or managed test suite, and
/// returns a structured [`TestReport`].
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if project detection fails or the underlying
/// test runner executable (`cargo` or `dotnet`) cannot be spawned.
pub fn run_test(options: &TestCliOptions) -> Result<TestReport> {
    let project = detect_project(&options.path)?;
    let plan = plan_workflow_command(&project, WorkflowAction::Test, options.release);
    let output = execute_plan(&plan)?;
    let exit_code = output.status.code().unwrap_or(1);
    let success = output.status.success();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let summary = summarize_test_output(project.kind, success, exit_code, &stdout, &stderr);

    Ok(TestReport {
        project_kind: project.kind,
        execution_plane: project.execution_plane,
        project_name: project.project_name,
        project_dir: project.root_dir.display().to_string(),
        manifest_path: project.manifest_path.display().to_string(),
        profile: plan.profile.clone(),
        command: plan.command_line(),
        success,
        exit_code,
        summary,
        stdout,
        stderr,
    })
}

fn execute_plan(plan: &WorkflowCommandPlan) -> Result<std::process::Output> {
    Command::new(&plan.program)
        .args(&plan.args)
        .current_dir(&plan.working_dir)
        .output()
        .map_err(|err| {
            ForgeError::tooling(
                776,
                format!(
                    "failed to launch `{}` for `forge {}`",
                    plan.program,
                    plan.action.as_str()
                ),
            )
            .with_context(plan.working_dir.display().to_string())
            .with_source(err)
        })
}

/// Discovers primary compiled artifact paths produced for `project` under `release`/debug.
pub fn discover_build_artifacts(project: &DetectedProject, release: bool) -> Vec<String> {
    let mut artifacts = Vec::new();
    match project.kind {
        ProjectKind::ManagedDotnet => {
            let cfg_dir =
                project
                    .root_dir
                    .join("bin")
                    .join(if release { "Release" } else { "Debug" });
            collect_dotnet_artifacts(&cfg_dir, &project.project_name, &mut artifacts);
        }
        ProjectKind::RustNative => {
            let profile_dir = resolve_cargo_target_dir(&project.root_dir).join(if release {
                "release"
            } else {
                "debug"
            });
            collect_cargo_artifacts(&profile_dir, &project.project_name, &mut artifacts);
        }
    }
    artifacts.sort();
    artifacts.dedup();
    artifacts
}

fn collect_dotnet_artifacts(cfg_dir: &Path, assembly_name: &str, out: &mut Vec<String>) {
    if !cfg_dir.is_dir() {
        return;
    }
    let dll_name = format!("{assembly_name}.dll");
    let exe_name = format!("{assembly_name}.exe");

    for candidate in [cfg_dir.join(&dll_name), cfg_dir.join(&exe_name)] {
        if candidate.is_file() {
            out.push(candidate.display().to_string());
        }
    }

    if let Ok(entries) = fs::read_dir(cfg_dir) {
        for entry in entries.flatten() {
            let subdir = entry.path();
            if subdir.is_dir() {
                for candidate in [subdir.join(&dll_name), subdir.join(&exe_name)] {
                    if candidate.is_file() {
                        out.push(candidate.display().to_string());
                    }
                }
            }
        }
    }
}

fn resolve_cargo_target_dir(project_root: &Path) -> PathBuf {
    if let Some(env_dir) = std::env::var_os("CARGO_TARGET_DIR")
        && !env_dir.is_empty()
    {
        return PathBuf::from(env_dir);
    }

    let local_target = project_root.join("target");
    if local_target.is_dir() {
        return local_target;
    }

    let mut current = project_root.parent();
    while let Some(dir) = current {
        let ancestor_target = dir.join("target");
        if dir.join("Cargo.toml").is_file() && ancestor_target.is_dir() {
            return ancestor_target;
        }
        current = dir.parent();
    }

    local_target
}

fn collect_cargo_artifacts(profile_dir: &Path, pkg_name: &str, out: &mut Vec<String>) {
    if !profile_dir.is_dir() {
        return;
    }
    let crate_ident = pkg_name.replace('-', "_");
    let candidates = [
        format!("{pkg_name}.exe"),
        pkg_name.to_owned(),
        format!("lib{crate_ident}.rlib"),
        format!("{crate_ident}.dll"),
        format!("lib{crate_ident}.so"),
        format!("lib{crate_ident}.dylib"),
    ];

    for file_name in candidates {
        let path = profile_dir.join(file_name);
        if path.is_file() {
            out.push(path.display().to_string());
        }
    }
}

/// Extracts a concise single-line summary from `cargo test` or `dotnet test` output.
pub fn summarize_test_output(
    kind: ProjectKind,
    success: bool,
    exit_code: i32,
    stdout: &str,
    stderr: &str,
) -> String {
    match kind {
        ProjectKind::RustNative => {
            let result_lines: Vec<&str> = stdout
                .lines()
                .map(str::trim)
                .filter(|line| line.starts_with("test result:"))
                .collect();
            if result_lines.len() == 1 {
                return result_lines[0].to_owned();
            }
            if result_lines.len() > 1 {
                let (mut passed, mut failed, mut ignored) = (0_u64, 0_u64, 0_u64);
                for line in &result_lines {
                    passed += parse_cargo_test_count(line, "passed");
                    failed += parse_cargo_test_count(line, "failed");
                    ignored += parse_cargo_test_count(line, "ignored");
                }
                let status = if success && failed == 0 {
                    "ok"
                } else {
                    "FAILED"
                };
                return format!(
                    "test result: {status}. {passed} passed; {failed} failed; {ignored} ignored ({} suites)",
                    result_lines.len()
                );
            }
        }
        ProjectKind::ManagedDotnet => {
            for source in [stdout, stderr] {
                for raw in source.lines() {
                    let line = raw.trim();
                    if line.starts_with("Passed!")
                        || line.starts_with("Failed!")
                        || line.starts_with("Total tests:")
                        || line.contains("No test is available")
                    {
                        return line.to_owned();
                    }
                }
            }
        }
    }

    if success {
        String::from("tests passed (exit code 0)")
    } else {
        format!("tests failed (exit code {exit_code})")
    }
}

fn parse_cargo_test_count(line: &str, label: &str) -> u64 {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    for pair in tokens.windows(2) {
        let word = pair[1].trim_end_matches(';').trim_end_matches('.');
        if word == label
            && let Ok(n) = pair[0].parse::<u64>()
        {
            return n;
        }
    }
    0
}

/// Formats a [`BuildReport`] for human-readable terminal output.
pub fn format_build_text(report: &BuildReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Build ===");
    let _ = writeln!(
        out,
        "{:<18} {} ({} / {})",
        "Project:",
        report.project_name,
        report.project_kind.as_str(),
        report.execution_plane.as_str()
    );
    let _ = writeln!(out, "{:<18} {}", "Directory:", report.project_dir);
    let _ = writeln!(out, "{:<18} {}", "Profile:", report.profile);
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
    if !report.artifacts.is_empty() {
        let _ = writeln!(out, "Artifacts:");
        for artifact in &report.artifacts {
            let _ = writeln!(out, "  - {artifact}");
        }
    }
    if !report.success && !report.stderr.trim().is_empty() {
        let _ = writeln!(out, "\nToolchain stderr:\n{}", report.stderr.trim_end());
    }
    out
}

/// Formats a [`TestReport`] for human-readable terminal output.
pub fn format_test_text(report: &TestReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Test ===");
    let _ = writeln!(
        out,
        "{:<18} {} ({} / {})",
        "Project:",
        report.project_name,
        report.project_kind.as_str(),
        report.execution_plane.as_str()
    );
    let _ = writeln!(out, "{:<18} {}", "Directory:", report.project_dir);
    let _ = writeln!(out, "{:<18} {}", "Profile:", report.profile);
    let _ = writeln!(out, "{:<18} {}", "Command:", report.command.join(" "));
    let _ = writeln!(
        out,
        "{:<18} {} (exit code {})",
        "Status:",
        if report.success { "PASSED" } else { "FAILED" },
        report.exit_code
    );
    let _ = writeln!(out, "{:<18} {}", "Summary:", report.summary);
    if !report.success && !report.stderr.trim().is_empty() {
        let _ = writeln!(out, "\nToolchain stderr:\n{}", report.stderr.trim_end());
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> Result<PathBuf> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "forge_cli_workflow_{tag}_{}_{nanos}_{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).map_err(|err| {
            ForgeError::tooling(779, "failed to create workflow test temp dir").with_source(err)
        })?;
        Ok(path)
    }

    #[test]
    fn detects_rust_and_managed_projects_and_plans_commands() -> Result<()> {
        let rust_dir = temp_dir("rust_detect")?;
        fs::write(
            rust_dir.join("Cargo.toml"),
            "[package]\nname = \"sample-native\"\nversion = \"0.1.0\"\n",
        )
        .map_err(|err| ForgeError::tooling(779, "write Cargo.toml failed").with_source(err))?;

        let rust_project = detect_project(&rust_dir)?;
        assert_eq!(rust_project.kind, ProjectKind::RustNative);
        assert_eq!(rust_project.execution_plane, ExecutionPlane::RustNative);
        assert_eq!(rust_project.project_name, "sample-native");

        let rust_build = plan_workflow_command(&rust_project, WorkflowAction::Build, true);
        assert_eq!(rust_build.program, "cargo");
        assert_eq!(rust_build.args, vec!["build", "--release"]);
        assert_eq!(rust_build.profile, "release");

        let rust_test = plan_workflow_command(&rust_project, WorkflowAction::Test, false);
        assert_eq!(rust_test.program, "cargo");
        assert_eq!(rust_test.args, vec!["test"]);
        assert_eq!(rust_test.profile, "debug");

        let rust_checks = plan_check_commands(&rust_project);
        assert_eq!(rust_checks.len(), 2);
        assert_eq!(rust_checks[0].name, "fmt");
        assert_eq!(
            rust_checks[0].command_line(),
            vec!["cargo", "fmt", "--check"]
        );
        assert_eq!(rust_checks[1].name, "clippy");
        assert_eq!(
            rust_checks[1].command_line(),
            vec!["cargo", "clippy", "--all-targets", "--", "-D", "warnings"]
        );

        let cs_dir = temp_dir("dotnet_detect")?;
        fs::write(
            cs_dir.join("HelloApp.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><AssemblyName>HelloAsm</AssemblyName></PropertyGroup></Project>",
        )
        .map_err(|err| ForgeError::tooling(779, "write csproj failed").with_source(err))?;

        let cs_project = detect_project(&cs_dir)?;
        assert_eq!(cs_project.kind, ProjectKind::ManagedDotnet);
        assert_eq!(cs_project.execution_plane, ExecutionPlane::ForgeClr);
        assert_eq!(cs_project.project_name, "HelloAsm");

        let cs_build = plan_workflow_command(&cs_project, WorkflowAction::Build, true);
        assert_eq!(cs_build.program, "dotnet");
        assert_eq!(
            cs_build.args,
            vec![
                "build",
                "HelloApp.csproj",
                "-c",
                "Release",
                "--nologo",
                "-p:RestoreIgnoreFailedSources=true"
            ]
        );
        assert_eq!(cs_build.profile, "release");

        let cs_test = plan_workflow_command(&cs_project, WorkflowAction::Test, false);
        assert_eq!(cs_test.program, "dotnet");
        assert_eq!(
            cs_test.args,
            vec![
                "test",
                "HelloApp.csproj",
                "-c",
                "Debug",
                "--nologo",
                "-p:RestoreIgnoreFailedSources=true"
            ]
        );
        assert_eq!(cs_test.profile, "debug");

        let cs_checks = plan_check_commands(&cs_project);
        assert_eq!(cs_checks.len(), 1);
        assert_eq!(cs_checks[0].name, "dotnet-build");
        assert_eq!(
            cs_checks[0].command_line(),
            vec![
                "dotnet",
                "build",
                "HelloApp.csproj",
                "--no-incremental",
                "--warnaserror",
                "--nologo",
                "-p:RestoreIgnoreFailedSources=true"
            ]
        );

        let _ = fs::remove_dir_all(&rust_dir);
        let _ = fs::remove_dir_all(&cs_dir);
        Ok(())
    }

    #[test]
    fn rejects_unknown_missing_and_ambiguous_project_directories() -> Result<()> {
        let empty_dir = temp_dir("unknown")?;
        let unknown_err = detect_project(&empty_dir).err();
        assert!(unknown_err.is_some());
        if let Some(err) = unknown_err {
            assert!(err.message().contains("unknown project directory"));
        }

        let ambiguous_dir = temp_dir("ambiguous")?;
        fs::write(
            ambiguous_dir.join("Cargo.toml"),
            "[package]\nname = \"a\"\n",
        )
        .map_err(|err| ForgeError::tooling(779, "write Cargo.toml failed").with_source(err))?;
        fs::write(ambiguous_dir.join("App.csproj"), "<Project />")
            .map_err(|err| ForgeError::tooling(779, "write csproj failed").with_source(err))?;
        let amb_err = detect_project(&ambiguous_dir).err();
        assert!(amb_err.is_some());
        if let Some(err) = amb_err {
            assert!(err.message().contains("ambiguous"));
        }

        let missing_dir = empty_dir.join("does_not_exist");
        assert!(detect_project(&missing_dir).is_err());

        let _ = fs::remove_dir_all(&empty_dir);
        let _ = fs::remove_dir_all(&ambiguous_dir);
        Ok(())
    }

    #[test]
    fn summarizes_cargo_and_dotnet_test_outputs() {
        let cargo_multi = "\
running 3 tests
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
running 2 tests
test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out
";
        let summary = summarize_test_output(ProjectKind::RustNative, true, 0, cargo_multi, "");
        assert_eq!(
            summary,
            "test result: ok. 5 passed; 0 failed; 1 ignored (2 suites)"
        );

        let dotnet_out = "Passed!  - Failed:     0, Passed:     4, Skipped:     0, Total:     4\n";
        let cs_summary = summarize_test_output(ProjectKind::ManagedDotnet, true, 0, dotnet_out, "");
        assert!(cs_summary.starts_with("Passed!"));
    }
}
