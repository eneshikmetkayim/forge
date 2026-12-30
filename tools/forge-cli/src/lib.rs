//! Unified **FORGE** CLI & Developer SDK library (`tools/forge-cli`).
//!
//! Provides both the programmatic command API and the `forge` binary entrypoint covering:
//!
//! - `forge init [--kind <kind>] [--name <name>] [--dir <path>] [--tier <tier>] [--force] [--dry-run] [--json]` —
//!   validated `forge.toml` project manifest creation with `--dry-run` preview and strict Windows
//!   reserved-name / path-traversal checks.
//! - `forge clean [--dir <path>] [--staged-only] [--dry-run] [--json]` — path-contained cleanup of
//!   known FORGE output directories (`dist`, `staging`, `.forge-cache`, `target`).
//! - `forge doctor [--json]` — host OS/arch, Rust/Cargo, `.NET 10` SDK, and execution-plane
//!   readiness diagnostics.
//! - `forge compat [--json]` — honest, evidence-backed compatibility reporting across `L1`-`L4`.
//! - `forge info [--path <dir>] [--json]` — fast structured workspace overview (version,
//!   `PolyForm-Noncommercial-1.0.0` license, crate counts by layer, and CLI subcommands).
//! - `forge audit [--path <dir>] [--json]` — deterministic licensing and architectural
//!   compliance verification (`LICENSE`, `THIRD_PARTY_NOTICES.txt`, crate licenses,
//!   `forge-win32` Windows isolation, `runtime/*` vs `desktop/*` separation, and graph edges).
//! - `forge inspect <path-to-dll> [--disasm] [--json]` — ECMA-335 PE/CLI metadata and `CIL`
//!   inspection reusing [`forge_inspect`], [`forge_pe`], [`forge_metadata`], and [`forge_cil`].
//! - `forge run <path-to-dll> [--interpreter|--jit|--tiered|--tier2] [--hot-threshold <n>] [--max-steps <n>] [--max-depth <n>] [--json]` — independent
//!   managed `.NET 10` execution on [`forge_clr`] / [`forge_run`].
//! - `forge new` — offline-buildable managed C# and Rust-native project scaffolding.
//! - `forge build [--path <dir>] [--release] [--json]` — auto-detected Rust-native (`cargo build`)
//!   and managed `.NET` (`dotnet build`) project builds with structured artifact reporting.
//! - `forge test [--path <dir>] [--release] [--json]` — auto-detected Rust-native (`cargo test`)
//!   and managed `.NET` (`dotnet test`) test execution with structured summaries.
//! - `forge check [--path <dir>] [--json]` — auto-detected formatting/lint verification
//!   (`cargo fmt --check` + `cargo clippy --all-targets -- -D warnings`, or `dotnet build --no-incremental --warnaserror`).
//! - `forge bench [--smoke] [--filter <substring>] [--warmup <n>] [--iterations <n>] [--json]` —
//!   reproducible `ForgeCLR` Tier 0 vs Tier 1 vs Tier 2 x64 JIT benchmark execution via `forge-bench`.
//! - `forge pack [stage] [--binary <path>] [--output-dir <dir>] [--name <bundle>] [--version <semver>] [--license-file <path>] [--third-party-notices <path>] [--msix-publisher <pub>] [--msix-name <id>] [--with-sbom] [--json]` —
//!   deterministic release bundle staging, sealing, and self-verification via `forge-pack`.
//! - `forge sbom [--out <path>] [--deterministic-timestamp <iso>] [--workspace <dir>] [--json]` —
//!   deterministic SPDX 2.3 JSON Software Bill of Materials generation via `forge-pack sbom`.
//!
//! # Examples
//!
//! ```
//! use forge_cli::{Command, DoctorOptions, build_compat_report, parse_args};
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let cmd = parse_args(["doctor", "--json"])?;
//! assert_eq!(cmd, Command::Doctor(DoctorOptions { json: true }));
//!
//! let compat = build_compat_report();
//! assert_eq!(compat.tiers.len(), 4);
//! assert_eq!(compat.tiers[2].verified_percent, Some(0));
//! assert_eq!(compat.tiers[3].verified_percent, Some(0));
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod audit;
pub mod bench;
pub mod clean;
pub mod cli;
pub mod compat;
pub mod doctor;
pub mod info;
pub mod inspect;
pub mod manifest;
pub mod pack;
pub mod run;
pub mod templates;
pub mod workflow;

use forge_foundation::{ForgeError, Result};
use serde::Serialize;

pub use audit::{
    AuditCheck, AuditReport, EXPECTED_LICENSE_URL, EXPECTED_REQUIRED_NOTICE,
    EXPECTED_WORKSPACE_LICENSE, audit_workspace, find_cargo_workspace_root_from, format_audit_text,
    resolve_workspace_dir, run_audit,
};
pub use bench::{
    BenchCommandPlan, BenchReport, find_bench_workspace_root_from, format_bench_text,
    looks_like_bench_workspace, plan_bench_command, resolve_bench_workspace_root, run_bench,
};
pub use clean::{
    ALL_OUTPUT_DIRS, CleanReport, CleanedEntry, STAGED_OUTPUT_DIRS, format_clean_text, run_clean,
    verify_contained_dir,
};
pub use cli::{
    ALL_SUBCOMMANDS, AuditCliOptions, BenchCliOptions, BuildCliOptions, CheckCliOptions,
    CleanCliOptions, Command, CompatOptions, DoctorOptions, HelpTopic, InfoCliOptions,
    InitCliOptions, InspectCliOptions, NewAction, NewCreateOptions, PackCliOptions, RunCliOptions,
    SbomCliOptions, TestCliOptions, parse_args, render_help, render_version,
};
pub use compat::{CompatReport, CompatibilityTierReport, build_compat_report, format_compat_text};
pub use doctor::{
    DoctorReport, DoctorWorkspaceReport, DotnetSdkEntry, DotnetSdkReport, ExecutionPlaneReadiness,
    HostEnvironment, REQUIRED_RUST_MSRV, RustToolchainReport, format_doctor_text,
    is_dotnet_10_version, parse_dotnet_sdks, run_doctor,
};
pub use info::{
    CANONICAL_LAYERS, InfoReport, LayerCrateSummary, collect_workspace_info, format_info_text,
    run_info,
};
pub use inspect::{
    AssemblyIdentitySummary, AssemblyRefSummary, CliHeaderSummary, DisassembledInstruction,
    InspectReport, MetadataRootSummary, MethodDefSummary, MethodDisasmSummary, inspect_structured,
    inspect_structured_bytes, inspect_text,
};
pub use manifest::{
    DEFAULT_MANIFEST_VERSION, ForgeManifest, InitReport, ManifestDiagnostic, ManifestProjectKind,
    PackagingManifestSection, ProjectManifestSection, RuntimeManifestSection, RuntimeTier,
    WINDOWS_RESERVED_DEVICE_NAMES, format_init_text, is_windows_reserved_device_name,
    parse_manifest_detailed, run_init, validate_project_name, validate_target_path_safety,
};
pub use pack::{
    DEFAULT_LICENSE_FILE, DEFAULT_PACK_NAME, DEFAULT_PACK_OUTPUT_DIR,
    DEFAULT_THIRD_PARTY_NOTICES_FILE, PackCommandPlan, PackReport, SbomCommandPlan, SbomReport,
    find_pack_workspace_root_from, format_pack_text, format_sbom_text, looks_like_pack_workspace,
    plan_pack_command, plan_sbom_command, resolve_pack_workspace_root, run_pack, run_sbom,
};
pub use run::{
    GcStatsReport, RunReport, TieredStatsReport, execution_mode_label, format_tiered_summary_text,
    jit_opt_level_label, run_buffered, run_streaming,
};
pub use templates::{
    PlannedFile, ScaffoldReport, TemplateDescriptor, TemplateKind, TemplateListReport,
    format_scaffold_text, format_template_list_text, list_templates, sanitize_csharp_name,
    sanitize_rust_package_name, scaffold_project,
};
pub use workflow::{
    BuildReport, CheckReport, CheckStepPlan, CheckStepReport, DetectedProject, ProjectKind,
    TestReport, WorkflowAction, WorkflowCommandPlan, detect_project, discover_build_artifacts,
    format_build_text, format_check_text, format_test_text, plan_check_commands,
    plan_workflow_command, run_build, run_check, run_test, summarize_test_output,
};

/// Result of executing a parsed [`Command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Exit code to return from the `forge` CLI process.
    pub exit_code: i32,
    /// Rendered stdout text to print (empty when streaming output was already written).
    pub stdout: String,
}

impl CommandOutput {
    /// Creates a successful (`exit_code = 0`) command output with the given `stdout`.
    pub const fn ok(stdout: String) -> Self {
        Self {
            exit_code: 0,
            stdout,
        }
    }
}

/// Executes a parsed [`Command`].
///
/// For `forge run` in text mode (`json == false`), managed `System.Console` output is streamed
/// directly to process `stdout` via [`run_streaming`] and [`CommandOutput::stdout`] is empty.
/// All other commands return their full rendered output in [`CommandOutput::stdout`].
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if inspection, managed execution, template scaffolding,
/// or JSON serialization fails.
pub fn execute_command(command: Command) -> Result<CommandOutput> {
    match command {
        Command::Help(topic) => Ok(CommandOutput::ok(render_help(topic))),
        Command::Version => Ok(CommandOutput::ok(render_version())),
        Command::Init(opts) => render_ok(&run_init(&opts)?, opts.json, format_init_text),
        Command::Clean(opts) => render_ok(&run_clean(&opts)?, opts.json, format_clean_text),
        Command::Doctor(opts) => render_ok(&run_doctor(), opts.json, format_doctor_text),
        Command::Compat(opts) => render_ok(&build_compat_report(), opts.json, format_compat_text),
        Command::Info(opts) => render_ok(&run_info(&opts)?, opts.json, format_info_text),
        Command::Audit(opts) => {
            let report = run_audit(&opts)?;
            render_with_code(&report, report.exit_code, opts.json, format_audit_text)
        }
        Command::Inspect(opts) => {
            let text = if opts.json {
                to_pretty_json(&inspect_structured(&opts.path, opts.disasm)?)?
            } else {
                inspect_text(&opts.path, opts.disasm)?
            };
            Ok(CommandOutput::ok(text))
        }
        Command::Run(opts) => {
            if opts.json {
                let report = run_buffered(&opts.path, opts.config, opts.execution_mode)?;
                let exit_code = report.exit_code;
                Ok(CommandOutput {
                    exit_code,
                    stdout: to_pretty_json(&report)?,
                })
            } else {
                let outcome = run_streaming(&opts.path, opts.config, opts.execution_mode)?;
                Ok(CommandOutput {
                    exit_code: outcome.exit_code,
                    stdout: String::new(),
                })
            }
        }
        Command::New(NewAction::List { json }) => {
            render_ok(&list_templates(), json, format_template_list_text)
        }
        Command::New(NewAction::Create(opts)) => {
            render_ok(&scaffold_project(&opts)?, opts.json, format_scaffold_text)
        }
        Command::Build(opts) => {
            let report = run_build(&opts)?;
            render_with_code(&report, report.exit_code, opts.json, format_build_text)
        }
        Command::Test(opts) => {
            let report = run_test(&opts)?;
            render_with_code(&report, report.exit_code, opts.json, format_test_text)
        }
        Command::Check(opts) => {
            let report = run_check(&opts)?;
            render_with_code(&report, report.exit_code, opts.json, format_check_text)
        }
        Command::Bench(opts) => {
            let report = run_bench(&opts)?;
            render_with_code(&report, report.exit_code, opts.json, format_bench_text)
        }
        Command::Pack(opts) => {
            let report = run_pack(&opts)?;
            render_with_code(&report, report.exit_code, opts.json, format_pack_text)
        }
        Command::Sbom(opts) => {
            let report = run_sbom(&opts)?;
            render_with_code(&report, report.exit_code, opts.json, format_sbom_text)
        }
    }
}

fn render_ok<T: Serialize>(
    report: &T,
    json: bool,
    format_text: fn(&T) -> String,
) -> Result<CommandOutput> {
    render_with_code(report, 0, json, format_text)
}

fn render_with_code<T: Serialize>(
    report: &T,
    exit_code: i32,
    json: bool,
    format_text: fn(&T) -> String,
) -> Result<CommandOutput> {
    let stdout = if json {
        to_pretty_json(report)?
    } else {
        format_text(report)
    };
    Ok(CommandOutput { exit_code, stdout })
}

fn to_pretty_json<T: Serialize>(value: &T) -> Result<String> {
    let mut rendered = serde_json::to_string_pretty(value).map_err(|err| {
        ForgeError::tooling(760, "failed to serialize CLI JSON report").with_source(err)
    })?;
    rendered.push('\n');
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executes_help_version_doctor_compat_and_template_list() -> Result<()> {
        let help = execute_command(parse_args(["--help"])?)?;
        assert_eq!(help.exit_code, 0);
        assert!(help.stdout.contains("FORGE Unified CLI"));

        let version = execute_command(parse_args(["--version"])?)?;
        assert_eq!(version.exit_code, 0);
        assert!(version.stdout.contains("forge "));

        let doctor = execute_command(parse_args(["doctor", "--json"])?)?;
        assert_eq!(doctor.exit_code, 0);
        assert!(doctor.stdout.contains("\"execution_planes\""));

        let compat = execute_command(parse_args(["compat", "--json"])?)?;
        assert_eq!(compat.exit_code, 0);
        assert!(compat.stdout.contains("\"unsupported_areas\""));

        let list = execute_command(parse_args(["new", "--list", "--json"])?)?;
        assert_eq!(list.exit_code, 0);
        assert!(list.stdout.contains("managed-console"));
        assert!(list.stdout.contains("native-desktop"));

        let info = execute_command(parse_args(["info", "--json"])?)?;
        assert_eq!(info.exit_code, 0);
        assert!(info.stdout.contains("\"layer_counts\""));
        assert!(info.stdout.contains("\"PolyForm-Noncommercial-1.0.0\""));
        Ok(())
    }
}
