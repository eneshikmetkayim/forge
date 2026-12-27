//! Unified **FORGE** CLI & Developer SDK library (`tools/forge-cli`).
//!
//! Provides both the programmatic command API and the `forge` binary entrypoint covering:
//!
//! - `forge doctor [--json]` — host OS/arch, Rust/Cargo, `.NET 10` SDK, and execution-plane
//!   readiness diagnostics.
//! - `forge compat [--json]` — honest, evidence-backed compatibility reporting across `L1`-`L4`.
//! - `forge inspect <path-to-dll> [--disasm] [--json]` — ECMA-335 PE/CLI metadata and `CIL`
//!   inspection reusing [`forge_inspect`], [`forge_pe`], [`forge_metadata`], and [`forge_cil`].
//! - `forge run <path-to-dll> [--interpreter|--jit|--tiered|--tier2] [--hot-threshold <n>] [--max-steps <n>] [--max-depth <n>] [--json]` — independent
//!   managed `.NET 10` execution on [`forge_clr`] / [`forge_run`].
//! - `forge new` — offline-buildable managed C# and Rust-native project scaffolding.
//! - `forge build [--path <dir>] [--release] [--json]` — auto-detected Rust-native (`cargo build`)
//!   and managed `.NET` (`dotnet build`) project builds with structured artifact reporting.
//! - `forge test [--path <dir>] [--release] [--json]` — auto-detected Rust-native (`cargo test`)
//!   and managed `.NET` (`dotnet test`) test execution with structured summaries.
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

pub mod cli;
pub mod compat;
pub mod doctor;
pub mod inspect;
pub mod run;
pub mod templates;
pub mod workflow;

use forge_foundation::{ForgeError, Result};
use serde::Serialize;

pub use cli::{
    BuildCliOptions, Command, CompatOptions, DoctorOptions, HelpTopic, InspectCliOptions,
    NewAction, NewCreateOptions, RunCliOptions, TestCliOptions, parse_args, render_help,
    render_version,
};
pub use compat::{CompatReport, CompatibilityTierReport, build_compat_report, format_compat_text};
pub use doctor::{
    DoctorReport, DoctorWorkspaceReport, DotnetSdkEntry, DotnetSdkReport, ExecutionPlaneReadiness,
    HostEnvironment, REQUIRED_RUST_MSRV, RustToolchainReport, format_doctor_text,
    is_dotnet_10_version, parse_dotnet_sdks, run_doctor,
};
pub use inspect::{
    AssemblyIdentitySummary, AssemblyRefSummary, CliHeaderSummary, DisassembledInstruction,
    InspectReport, MetadataRootSummary, MethodDefSummary, MethodDisasmSummary, inspect_structured,
    inspect_structured_bytes, inspect_text,
};
pub use run::{
    GcStatsReport, RunReport, TieredStatsReport, execution_mode_label, format_tiered_summary_text,
    jit_opt_level_label, run_buffered, run_streaming,
};
pub use templates::{
    ScaffoldReport, TemplateDescriptor, TemplateKind, TemplateListReport, format_scaffold_text,
    format_template_list_text, list_templates, sanitize_csharp_name, sanitize_rust_package_name,
    scaffold_project,
};
pub use workflow::{
    BuildReport, DetectedProject, ProjectKind, TestReport, WorkflowAction, WorkflowCommandPlan,
    detect_project, discover_build_artifacts, format_build_text, format_test_text,
    plan_workflow_command, run_build, run_test, summarize_test_output,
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
        Command::Doctor(opts) => {
            let report = run_doctor();
            let text = if opts.json {
                to_pretty_json(&report)?
            } else {
                format_doctor_text(&report)
            };
            Ok(CommandOutput::ok(text))
        }
        Command::Compat(opts) => {
            let report = build_compat_report();
            let text = if opts.json {
                to_pretty_json(&report)?
            } else {
                format_compat_text(&report)
            };
            Ok(CommandOutput::ok(text))
        }
        Command::Inspect(opts) => {
            let text = if opts.json {
                let report = inspect_structured(&opts.path, opts.disasm)?;
                to_pretty_json(&report)?
            } else {
                inspect_text(&opts.path, opts.disasm)?
            };
            Ok(CommandOutput::ok(text))
        }
        Command::Run(opts) => {
            if opts.json {
                let report = run_buffered(&opts.path, opts.config, opts.execution_mode)?;
                let exit_code = report.exit_code;
                let text = to_pretty_json(&report)?;
                Ok(CommandOutput {
                    exit_code,
                    stdout: text,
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
            let report = list_templates();
            let text = if json {
                to_pretty_json(&report)?
            } else {
                format_template_list_text(&report)
            };
            Ok(CommandOutput::ok(text))
        }
        Command::New(NewAction::Create(opts)) => {
            let report = scaffold_project(&opts)?;
            let text = if opts.json {
                to_pretty_json(&report)?
            } else {
                format_scaffold_text(&report)
            };
            Ok(CommandOutput::ok(text))
        }
        Command::Build(opts) => {
            let report = run_build(&opts)?;
            let exit_code = report.exit_code;
            let text = if opts.json {
                to_pretty_json(&report)?
            } else {
                format_build_text(&report)
            };
            Ok(CommandOutput {
                exit_code,
                stdout: text,
            })
        }
        Command::Test(opts) => {
            let report = run_test(&opts)?;
            let exit_code = report.exit_code;
            let text = if opts.json {
                to_pretty_json(&report)?
            } else {
                format_test_text(&report)
            };
            Ok(CommandOutput {
                exit_code,
                stdout: text,
            })
        }
    }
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
        Ok(())
    }
}
