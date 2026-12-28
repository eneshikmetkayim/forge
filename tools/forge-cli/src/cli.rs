//! Pure-Rust command-line argument parser and help text renderer for `forge`.

use std::path::PathBuf;

use forge_clr::{
    DEFAULT_HOT_CALL_THRESHOLD, ExecutionConfig, ExecutionMode, OptLevel, TieredConfig,
};
use forge_foundation::{ForgeError, Result, WorkspaceInfo};

/// All 16 top-level subcommands exposed by the unified `forge` CLI.
pub const ALL_SUBCOMMANDS: [&str; 16] = [
    "init", "clean", "doctor", "compat", "info", "audit", "new", "build", "test", "check", "bench",
    "pack", "sbom", "inspect", "run", "help",
];

/// Help topic requested by `--help` or `forge help [topic]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelpTopic {
    /// Top-level `forge` usage summary.
    General,
    /// `forge init` help.
    Init,
    /// `forge clean` help.
    Clean,
    /// `forge doctor` help.
    Doctor,
    /// `forge compat` help.
    Compat,
    /// `forge info` help.
    Info,
    /// `forge audit` help.
    Audit,
    /// `forge inspect` help.
    Inspect,
    /// `forge run` help.
    Run,
    /// `forge new` help.
    New,
    /// `forge build` help.
    Build,
    /// `forge test` help.
    Test,
    /// `forge check` help.
    Check,
    /// `forge bench` help.
    Bench,
    /// `forge pack` help.
    Pack,
    /// `forge sbom` help.
    Sbom,
}

/// Options for `forge doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DoctorOptions {
    /// Emit deterministic JSON output instead of a human-readable status table.
    pub json: bool,
}

/// Options for `forge compat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompatOptions {
    /// Emit deterministic JSON output instead of a human-readable report.
    pub json: bool,
}

/// Options for `forge info [--path <dir>] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InfoCliOptions {
    /// Optional explicit workspace directory (defaults to auto-discovered workspace root).
    pub path: Option<PathBuf>,
    /// Emit deterministic JSON output instead of human-readable text.
    pub json: bool,
}

/// Options for `forge audit [--path <dir>] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditCliOptions {
    /// Optional explicit workspace directory (defaults to auto-discovered workspace root).
    pub path: Option<PathBuf>,
    /// Emit deterministic JSON output instead of human-readable text.
    pub json: bool,
}

/// Options for `forge inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectCliOptions {
    /// Path to the managed `.dll` or `.exe` assembly.
    pub path: PathBuf,
    /// When `true`, decode and include `CIL` instructions for each method with a non-zero `RVA`.
    pub disasm: bool,
    /// Emit structured JSON output instead of human-readable text.
    pub json: bool,
}

/// Options for `forge run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunCliOptions {
    /// Path to the managed `.dll` assembly to execute on `ForgeCLR`.
    pub path: PathBuf,
    /// Execution guardrails applied to `ForgeCLR`.
    pub config: ExecutionConfig,
    /// Execution backend mode (`InterpreterOnly`, `JitWithInterpreterFallback`, or `TieredJit`).
    pub execution_mode: ExecutionMode,
    /// Emit structured JSON output including execution mode, stdout, exit code, instruction count,
    /// GC stats, and tiered JIT stats.
    pub json: bool,
}

/// Sub-action for `forge new`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewAction {
    /// List available project templates (`forge new --list [--json]`).
    List {
        /// Emit deterministic JSON output.
        json: bool,
    },
    /// Scaffold a new project from a named template.
    Create(NewCreateOptions),
}

/// Options for `forge init [--kind <kind>] [--name <name>] [--dir <path>] [--tier <tier>] [--force] [--dry-run] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InitCliOptions {
    /// Project kind (`managed-console`, `native-web`, `native-service`, `desktop-app`, `cli-tool`).
    pub kind: Option<String>,
    /// Optional explicit project name (inferred from target directory name when omitted).
    pub name: Option<String>,
    /// Target directory where `forge.toml` is initialized (defaults to `.`).
    pub dir: Option<PathBuf>,
    /// Optional runtime tier override (`tier0`, `tier1`, `tier2`; defaults to `tier0`).
    pub tier: Option<String>,
    /// Allow overwriting an existing `forge.toml`.
    pub force: bool,
    /// Validate and preview `forge.toml` without writing to disk.
    pub dry_run: bool,
    /// Emit deterministic JSON output.
    pub json: bool,
}

/// Options for `forge clean [--dir <path>] [--staged-only] [--dry-run] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CleanCliOptions {
    /// Target project or workspace directory (defaults to `.`).
    pub dir: Option<PathBuf>,
    /// Clean only staged/cache directories (`dist`, `staging`, `.forge-cache`), preserving `target`.
    pub staged_only: bool,
    /// Report planned deletions and reclaimable bytes without deleting anything.
    pub dry_run: bool,
    /// Emit deterministic JSON output.
    pub json: bool,
}

/// Options for scaffolding a project with `forge new <template> <output-dir>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCreateOptions {
    /// Template identifier (`managed-console`, `native-service`, `native-web`, `native-desktop`, `cli-tool`, `desktop-app`).
    pub template: String,
    /// Target directory where the project files will be generated.
    pub output_dir: PathBuf,
    /// Optional explicit project/package name override.
    pub name: Option<String>,
    /// Optional path to the local FORGE workspace root for native path dependencies.
    pub forge_root: Option<PathBuf>,
    /// Allow writing into an existing non-empty directory.
    pub force: bool,
    /// Preview planned files and byte counts without writing to disk.
    pub dry_run: bool,
    /// Emit deterministic JSON output.
    pub json: bool,
}

/// Options for `forge build [--path <dir>] [--release] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildCliOptions {
    /// Target project directory (defaults to `.`).
    pub path: PathBuf,
    /// Build in release mode (`cargo build --release` / `dotnet build -c Release`).
    pub release: bool,
    /// Emit deterministic JSON output.
    pub json: bool,
}

impl Default for BuildCliOptions {
    fn default() -> Self {
        Self {
            path: PathBuf::from("."),
            release: false,
            json: false,
        }
    }
}

/// Options for `forge test [--path <dir>] [--release] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestCliOptions {
    /// Target project directory (defaults to `.`).
    pub path: PathBuf,
    /// Run tests in release mode (`cargo test --release` / `dotnet test -c Release`).
    pub release: bool,
    /// Emit deterministic JSON output.
    pub json: bool,
}

impl Default for TestCliOptions {
    fn default() -> Self {
        Self {
            path: PathBuf::from("."),
            release: false,
            json: false,
        }
    }
}

/// Options for `forge check [--path <dir>] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckCliOptions {
    /// Target project directory (defaults to `.`).
    pub path: PathBuf,
    /// Emit deterministic JSON output.
    pub json: bool,
}

impl Default for CheckCliOptions {
    fn default() -> Self {
        Self {
            path: PathBuf::from("."),
            json: false,
        }
    }
}

/// Options for `forge bench [--smoke] [--filter <substring>] [--warmup <n>] [--iterations <n>] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BenchCliOptions {
    /// Use compact benchmark inputs and low iteration counts for fast smoke runs.
    pub smoke: bool,
    /// Optional substring filter matching benchmark kernel names.
    pub filter: Option<String>,
    /// Optional untimed warmup iteration count override.
    pub warmup: Option<usize>,
    /// Optional timed iteration count override (must be >= 1 when specified).
    pub iterations: Option<usize>,
    /// Emit deterministic JSON output.
    pub json: bool,
}

/// Options for `forge pack [stage] [--binary <path>] [--output-dir <dir>] [--name <bundle>] [--version <semver>] [--license-file <path>] [--third-party-notices <path>] [--msix-publisher <pub>] [--msix-name <id>] [--with-sbom] [--sbom-workspace <dir>] [--deterministic-timestamp <iso>] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PackCliOptions {
    /// One or more executable binary paths to stage into `bin/<exe>`.
    pub binaries: Vec<PathBuf>,
    /// Destination directory where `<name>-<version>.zip` and `SHA256SUMS.txt` are written.
    pub output_dir: Option<PathBuf>,
    /// Release bundle package name.
    pub name: Option<String>,
    /// Release semantic version (e.g. `0.1.0`).
    pub version: Option<String>,
    /// Optional explicit `LICENSE` file path (defaults to `<workspace>/LICENSE`).
    pub license_file: Option<PathBuf>,
    /// Optional explicit `THIRD_PARTY_NOTICES.txt` path (defaults to `<workspace>/THIRD_PARTY_NOTICES.txt`).
    pub third_party_notices: Option<PathBuf>,
    /// Optional MSIX `Publisher` (`CN=...`); must be paired with `msix_name`.
    pub msix_publisher: Option<String>,
    /// Optional MSIX `Identity Name`; must be paired with `msix_publisher`.
    pub msix_name: Option<String>,
    /// Generate SPDX 2.3 `sbom.spdx.json` inside the staged bundle and write sorted `SHA256SUMS.txt`.
    pub with_sbom: bool,
    /// Optional workspace root used for SPDX SBOM generation when `with_sbom` is `true`.
    pub sbom_workspace_root: Option<PathBuf>,
    /// Optional deterministic UTC ISO-8601 timestamp for SPDX SBOM generation.
    pub sbom_deterministic_timestamp: Option<String>,
    /// Emit deterministic JSON output.
    pub json: bool,
}

/// Options for `forge sbom [--out <path>] [--deterministic-timestamp <iso>] [--workspace <dir>] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SbomCliOptions {
    /// Optional output path where SPDX 2.3 JSON is written (prints SPDX JSON to stdout when omitted).
    pub out: Option<PathBuf>,
    /// Optional deterministic UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub deterministic_timestamp: Option<String>,
    /// Optional explicit Cargo workspace directory (defaults to auto-discovered FORGE workspace root).
    pub workspace: Option<PathBuf>,
    /// Emit structured machine-readable JSON summary output.
    pub json: bool,
}

/// Parsed top-level `forge` CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Display help text for the requested topic.
    Help(HelpTopic),
    /// Display `forge` version information.
    Version,
    /// Initialize a validated `forge.toml` project manifest.
    Init(InitCliOptions),
    /// Remove known FORGE build and staging output directories safely within `--dir`.
    Clean(CleanCliOptions),
    /// Probe and report host development environment readiness.
    Doctor(DoctorOptions),
    /// Report honest, evidence-backed FORGE compatibility coverage.
    Compat(CompatOptions),
    /// Display fast structured FORGE workspace version, license, layer crate counts, and CLI subcommands.
    Info(InfoCliOptions),
    /// Run deterministic architectural and licensing compliance checks on a FORGE workspace.
    Audit(AuditCliOptions),
    /// Inspect an ECMA-335 PE/CLI managed assembly.
    Inspect(InspectCliOptions),
    /// Execute a managed `.NET 10` assembly independently on `ForgeCLR`.
    Run(RunCliOptions),
    /// List or scaffold developer project templates.
    New(NewAction),
    /// Auto-detect and build a Rust-native (`Cargo.toml`) or managed `.NET` (`*.csproj`) project.
    Build(BuildCliOptions),
    /// Auto-detect and test a Rust-native (`Cargo.toml`) or managed `.NET` (`*.csproj`) project.
    Test(TestCliOptions),
    /// Auto-detect and lint/format-check a Rust-native (`Cargo.toml`) or managed `.NET` (`*.csproj`) project.
    Check(CheckCliOptions),
    /// Run the `ForgeCLR` Tier 0 vs Tier 1 vs Tier 2 x64 JIT benchmark suite (`forge-bench`).
    Bench(BenchCliOptions),
    /// Stage, seal, and self-verify a deterministic Windows 11 release bundle (`forge-pack`).
    Pack(PackCliOptions),
    /// Generate a deterministic SPDX 2.3 JSON Software Bill of Materials (`forge-pack sbom`).
    Sbom(SbomCliOptions),
}

const TOP_USAGE: &str = "usage: forge <init|clean|doctor|compat|info|audit|new|build|test|check|bench|pack|sbom|inspect|run|help> [options] | forge --version";

/// Parses command-line arguments (excluding `argv[0]`) into a typed [`Command`].
///
/// # Errors
///
/// Returns a structured [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if an
/// unknown subcommand, unrecognized option, or missing/invalid argument is supplied.
pub fn parse_args<I, S>(args: I) -> Result<Command>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let Some((first, rest)) = items.split_first() else {
        return Ok(Command::Help(HelpTopic::General));
    };

    match first.as_str() {
        "-h" | "--help" => Ok(Command::Help(HelpTopic::General)),
        "-V" | "--version" | "version" => Ok(Command::Version),
        "help" => parse_help_args(rest),
        "init" => parse_init_args(rest),
        "clean" => parse_clean_args(rest),
        "doctor" => parse_doctor_args(rest),
        "compat" => parse_compat_args(rest),
        "info" => parse_info_args(rest),
        "audit" => parse_audit_args(rest),
        "inspect" => parse_inspect_args(rest),
        "run" => parse_run_args(rest),
        "new" => parse_new_args(rest),
        "build" => parse_build_args(rest),
        "test" => parse_test_args(rest),
        "check" => parse_check_args(rest),
        "bench" => parse_bench_args(rest),
        "pack" => parse_pack_args(rest),
        "sbom" => parse_sbom_args(rest),
        other => Err(
            ForgeError::tooling(700, format!("unrecognized command or option: {other}"))
                .with_context(TOP_USAGE),
        ),
    }
}

fn parse_help_args(args: &[String]) -> Result<Command> {
    match args {
        [] => Ok(Command::Help(HelpTopic::General)),
        [topic] => match topic.as_str() {
            "init" => Ok(Command::Help(HelpTopic::Init)),
            "clean" => Ok(Command::Help(HelpTopic::Clean)),
            "doctor" => Ok(Command::Help(HelpTopic::Doctor)),
            "compat" => Ok(Command::Help(HelpTopic::Compat)),
            "info" => Ok(Command::Help(HelpTopic::Info)),
            "audit" => Ok(Command::Help(HelpTopic::Audit)),
            "inspect" => Ok(Command::Help(HelpTopic::Inspect)),
            "run" => Ok(Command::Help(HelpTopic::Run)),
            "new" => Ok(Command::Help(HelpTopic::New)),
            "build" => Ok(Command::Help(HelpTopic::Build)),
            "test" => Ok(Command::Help(HelpTopic::Test)),
            "check" => Ok(Command::Help(HelpTopic::Check)),
            "bench" => Ok(Command::Help(HelpTopic::Bench)),
            "pack" => Ok(Command::Help(HelpTopic::Pack)),
            "sbom" => Ok(Command::Help(HelpTopic::Sbom)),
            "help" => Ok(Command::Help(HelpTopic::General)),
            other => Err(
                ForgeError::tooling(701, format!("unknown help topic: {other}")).with_context(
                    "valid topics: init, clean, doctor, compat, info, audit, new, build, test, check, bench, pack, sbom, inspect, run, help",
                ),
            ),
        },
        _ => Err(
            ForgeError::tooling(702, "too many arguments to `forge help`").with_context(
                "usage: forge help [init|clean|doctor|compat|info|audit|new|build|test|check|bench|pack|sbom|inspect|run|help]",
            ),
        ),
    }
}

fn parse_init_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge init [--kind <kind>] [--name <name>] [--dir <path>] [--tier <tier>] [--force] [--dry-run] [--json]";
    let mut opts = InitCliOptions::default();
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        let (flag, inline) = match arg.split_once('=') {
            Some((lhs, rhs)) => (lhs, Some(rhs)),
            None => (arg.as_str(), None),
        };
        match flag {
            "-h" | "--help" if inline.is_none() => return Ok(Command::Help(HelpTopic::Init)),
            "--dry-run" if inline.is_none() => opts.dry_run = true,
            "--force" if inline.is_none() => opts.force = true,
            "--json" if inline.is_none() => opts.json = true,
            "--kind" => {
                let raw = take_flag_value(
                    args,
                    &mut idx,
                    inline,
                    751,
                    "--kind requires a project kind value",
                    USAGE,
                )?;
                opts.kind = Some(raw.to_owned());
            }
            "--name" => {
                let raw = take_flag_value(
                    args,
                    &mut idx,
                    inline,
                    751,
                    "--name requires a project name argument",
                    USAGE,
                )?;
                opts.name = Some(raw.to_owned());
            }
            "--dir" | "--path" => {
                let raw = take_flag_value(
                    args,
                    &mut idx,
                    inline,
                    751,
                    "--dir requires a directory path argument",
                    USAGE,
                )?;
                if raw.trim().is_empty() {
                    return Err(ForgeError::tooling(
                        751,
                        "--dir requires a non-empty directory path",
                    )
                    .with_context(USAGE));
                }
                opts.dir = Some(PathBuf::from(raw));
            }
            "--tier" => {
                let raw = take_flag_value(
                    args,
                    &mut idx,
                    inline,
                    751,
                    "--tier requires a runtime tier value (tier0|tier1|tier2)",
                    USAGE,
                )?;
                opts.tier = Some(raw.to_owned());
            }
            other => {
                return Err(ForgeError::tooling(
                    752,
                    format!("unrecognized option or argument for `forge init`: {other}"),
                )
                .with_context(USAGE));
            }
        }
        idx += 1;
    }

    Ok(Command::Init(opts))
}

fn parse_clean_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge clean [--dir <path>] [--staged-only] [--dry-run] [--json]";
    let mut opts = CleanCliOptions::default();
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        let (flag, inline) = match arg.split_once('=') {
            Some((lhs, rhs)) => (lhs, Some(rhs)),
            None => (arg.as_str(), None),
        };
        match flag {
            "-h" | "--help" if inline.is_none() => return Ok(Command::Help(HelpTopic::Clean)),
            "--staged-only" if inline.is_none() => opts.staged_only = true,
            "--dry-run" if inline.is_none() => opts.dry_run = true,
            "--json" if inline.is_none() => opts.json = true,
            "--dir" | "--path" => {
                let raw = take_flag_value(
                    args,
                    &mut idx,
                    inline,
                    753,
                    "--dir requires a directory path argument",
                    USAGE,
                )?;
                if raw.trim().is_empty() {
                    return Err(ForgeError::tooling(
                        753,
                        "--dir requires a non-empty directory path",
                    )
                    .with_context(USAGE));
                }
                opts.dir = Some(PathBuf::from(raw));
            }
            other if other.starts_with('-') => {
                return Err(ForgeError::tooling(
                    754,
                    format!("unrecognized option for `forge clean`: {arg}"),
                )
                .with_context(USAGE));
            }
            positional => {
                if opts.dir.is_some() {
                    return Err(ForgeError::tooling(
                        755,
                        format!("unexpected extra positional argument: {positional}"),
                    )
                    .with_context(USAGE));
                }
                opts.dir = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    Ok(Command::Clean(opts))
}

fn parse_doctor_args(args: &[String]) -> Result<Command> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help(HelpTopic::Doctor)),
            "--json" => json = true,
            other => {
                return Err(ForgeError::tooling(
                    710,
                    format!("unrecognized option for `forge doctor`: {other}"),
                )
                .with_context("usage: forge doctor [--json]"));
            }
        }
    }
    Ok(Command::Doctor(DoctorOptions { json }))
}

fn parse_compat_args(args: &[String]) -> Result<Command> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help(HelpTopic::Compat)),
            "--json" => json = true,
            other => {
                return Err(ForgeError::tooling(
                    711,
                    format!("unrecognized option for `forge compat`: {other}"),
                )
                .with_context("usage: forge compat [--json]"));
            }
        }
    }
    Ok(Command::Compat(CompatOptions { json }))
}

fn parse_info_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge info [--path <dir>] [--json]";
    let Some((path, json)) = parse_optional_path_json_flags(args, "info", USAGE)? else {
        return Ok(Command::Help(HelpTopic::Info));
    };
    Ok(Command::Info(InfoCliOptions { path, json }))
}

fn parse_audit_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge audit [--path <dir>] [--json]";
    let Some((path, json)) = parse_optional_path_json_flags(args, "audit", USAGE)? else {
        return Ok(Command::Help(HelpTopic::Audit));
    };
    Ok(Command::Audit(AuditCliOptions { path, json }))
}

fn parse_optional_path_json_flags(
    args: &[String],
    subcommand: &str,
    usage: &str,
) -> Result<Option<(Option<PathBuf>, bool)>> {
    let mut path: Option<PathBuf> = None;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--json" => json = true,
            "--path" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    ForgeError::tooling(747, "--path requires a directory path argument")
                        .with_context(usage)
                })?;
                if value.trim().is_empty() {
                    return Err(ForgeError::tooling(
                        747,
                        "--path requires a non-empty directory path",
                    )
                    .with_context(usage));
                }
                path = Some(PathBuf::from(value));
            }
            other if other.starts_with("--path=") => {
                let value = other.trim_start_matches("--path=");
                if value.trim().is_empty() {
                    return Err(ForgeError::tooling(
                        747,
                        "--path requires a non-empty directory path",
                    )
                    .with_context(usage));
                }
                path = Some(PathBuf::from(value));
            }
            flag if flag.starts_with('-') => {
                return Err(ForgeError::tooling(
                    748,
                    format!("unrecognized option for `forge {subcommand}`: {flag}"),
                )
                .with_context(usage));
            }
            positional => {
                if path.is_some() {
                    return Err(ForgeError::tooling(
                        749,
                        format!("unexpected extra positional argument: {positional}"),
                    )
                    .with_context(usage));
                }
                path = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    Ok(Some((path, json)))
}

fn parse_inspect_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge inspect <path-to-dll> [--disasm] [--json]";
    let mut path: Option<PathBuf> = None;
    let mut disasm = false;
    let mut json = false;

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help(HelpTopic::Inspect)),
            "--disasm" => disasm = true,
            "--json" => json = true,
            flag if flag.starts_with('-') => {
                return Err(ForgeError::tooling(
                    712,
                    format!("unrecognized option for `forge inspect`: {flag}"),
                )
                .with_context(USAGE));
            }
            positional => {
                if path.is_some() {
                    return Err(ForgeError::tooling(
                        713,
                        format!("unexpected extra positional argument: {positional}"),
                    )
                    .with_context(USAGE));
                }
                path = Some(PathBuf::from(positional));
            }
        }
    }

    let path = path.ok_or_else(|| {
        ForgeError::tooling(714, "missing assembly path argument for `forge inspect`")
            .with_context(USAGE)
    })?;

    Ok(Command::Inspect(InspectCliOptions { path, disasm, json }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunModeFlag {
    Interpreter,
    Jit,
    Tiered,
}

fn parse_run_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge run <path-to-dll> [--interpreter|--jit|--tiered|--tier2] [--hot-threshold <n>] [--max-steps <n>] [--max-depth <n>] [--json]";
    let mut path: Option<PathBuf> = None;
    let mut config = ExecutionConfig::default();
    let mut mode_flag: Option<RunModeFlag> = None;
    let mut tier2 = false;
    let mut hot_threshold: Option<u32> = None;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help(HelpTopic::Run)),
            "--json" => json = true,
            "--interpreter" => {
                set_run_mode_flag(&mut mode_flag, RunModeFlag::Interpreter, USAGE)?;
            }
            "--jit" => {
                set_run_mode_flag(&mut mode_flag, RunModeFlag::Jit, USAGE)?;
            }
            "--tiered" => {
                set_run_mode_flag(&mut mode_flag, RunModeFlag::Tiered, USAGE)?;
            }
            "--tier2" => {
                set_run_mode_flag(&mut mode_flag, RunModeFlag::Tiered, USAGE)?;
                tier2 = true;
            }
            "--hot-threshold" => {
                idx += 1;
                let raw = args.get(idx).ok_or_else(|| {
                    ForgeError::tooling(729, "--hot-threshold requires an integer value")
                        .with_context(USAGE)
                })?;
                hot_threshold = Some(parse_u32_flag("--hot-threshold", raw, USAGE)?);
            }
            other if other.starts_with("--hot-threshold=") => {
                let raw = other.trim_start_matches("--hot-threshold=");
                hot_threshold = Some(parse_u32_flag("--hot-threshold", raw, USAGE)?);
            }
            "--max-steps" => {
                idx += 1;
                let raw = args.get(idx).ok_or_else(|| {
                    ForgeError::tooling(715, "--max-steps requires an integer value")
                        .with_context(USAGE)
                })?;
                config.max_steps = parse_u64_flag("--max-steps", raw, USAGE)?;
            }
            "--max-depth" => {
                idx += 1;
                let raw = args.get(idx).ok_or_else(|| {
                    ForgeError::tooling(716, "--max-depth requires an integer value")
                        .with_context(USAGE)
                })?;
                config.max_call_depth = parse_usize_flag("--max-depth", raw, USAGE)?;
            }
            other if other.starts_with("--max-steps=") => {
                let raw = other.trim_start_matches("--max-steps=");
                config.max_steps = parse_u64_flag("--max-steps", raw, USAGE)?;
            }
            other if other.starts_with("--max-depth=") => {
                let raw = other.trim_start_matches("--max-depth=");
                config.max_call_depth = parse_usize_flag("--max-depth", raw, USAGE)?;
            }
            flag if flag.starts_with('-') => {
                return Err(ForgeError::tooling(
                    717,
                    format!("unrecognized option for `forge run`: {flag}"),
                )
                .with_context(USAGE));
            }
            positional => {
                if path.is_some() {
                    return Err(ForgeError::tooling(
                        718,
                        format!("unexpected extra positional argument: {positional}"),
                    )
                    .with_context(USAGE));
                }
                path = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let execution_mode = resolve_run_execution_mode(mode_flag, tier2, hot_threshold, USAGE)?;

    let path = path.ok_or_else(|| {
        ForgeError::tooling(719, "missing assembly path argument for `forge run`")
            .with_context(USAGE)
    })?;

    Ok(Command::Run(RunCliOptions {
        path,
        config,
        execution_mode,
        json,
    }))
}

fn resolve_run_execution_mode(
    mode_flag: Option<RunModeFlag>,
    tier2: bool,
    hot_threshold: Option<u32>,
    usage: &str,
) -> Result<ExecutionMode> {
    if hot_threshold.is_some() && mode_flag != Some(RunModeFlag::Tiered) {
        return Err(ForgeError::tooling(
            731,
            "--hot-threshold requires `--tiered` or `--tier2` execution mode",
        )
        .with_context(usage));
    }

    Ok(match mode_flag.unwrap_or(RunModeFlag::Interpreter) {
        RunModeFlag::Interpreter => ExecutionMode::InterpreterOnly,
        RunModeFlag::Jit => ExecutionMode::JitWithInterpreterFallback,
        RunModeFlag::Tiered => {
            let mut tiered = TieredConfig::new(hot_threshold.unwrap_or(DEFAULT_HOT_CALL_THRESHOLD));
            if tier2 {
                tiered = tiered.with_opt_level(OptLevel::Tier2Optimizing);
            }
            ExecutionMode::TieredJit(tiered)
        }
    })
}

fn set_run_mode_flag(slot: &mut Option<RunModeFlag>, next: RunModeFlag, usage: &str) -> Result<()> {
    if let Some(prev) = *slot
        && prev != next
    {
        return Err(ForgeError::tooling(
            730,
            "conflicting execution mode flags for `forge run`: choose at most one of --interpreter, --jit, or --tiered/--tier2",
        )
        .with_context(usage));
    }
    *slot = Some(next);
    Ok(())
}

fn parse_non_empty_template_flag(raw: &str, usage: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ForgeError::tooling(
            720,
            "--template requires a non-empty template identifier",
        )
        .with_context(usage));
    }
    Ok(trimmed.to_owned())
}

fn take_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    inline: Option<&'a str>,
    code: u16,
    msg: &str,
    usage: &str,
) -> Result<&'a str> {
    if let Some(val) = inline {
        return Ok(val);
    }
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| ForgeError::tooling(code, msg).with_context(usage))
}

struct NewCreateFlags {
    name: Option<String>,
    forge_root: Option<PathBuf>,
    force: bool,
    dry_run: bool,
    json: bool,
}

fn finalize_new_create(
    template_flag: Option<String>,
    positionals: Vec<String>,
    flags: NewCreateFlags,
    usage: &str,
) -> Result<Command> {
    let mut pos_iter = positionals.into_iter();
    let template = match template_flag {
        Some(explicit) => explicit,
        None => pos_iter.next().ok_or_else(|| {
            ForgeError::tooling(724, "missing `<template>` argument for `forge new`")
                .with_context(usage)
        })?,
    };
    let output_dir = pos_iter.next().map(PathBuf::from).ok_or_else(|| {
        ForgeError::tooling(725, "missing `<output-dir>` argument for `forge new`")
            .with_context(usage)
    })?;
    if let Some(extra) = pos_iter.next() {
        return Err(ForgeError::tooling(
            726,
            format!("unexpected extra positional argument: {extra}"),
        )
        .with_context(usage));
    }

    Ok(Command::New(NewAction::Create(NewCreateOptions {
        template,
        output_dir,
        name: flags.name,
        forge_root: flags.forge_root,
        force: flags.force,
        dry_run: flags.dry_run,
        json: flags.json,
    })))
}

fn parse_new_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge new --list [--json] | forge new [--template] <template> <output-dir> [--name <name>] [--forge-root <path>] [--force] [--dry-run] [--json]";
    let mut list = false;
    let mut force = false;
    let mut dry_run = false;
    let mut json = false;
    let mut template_flag: Option<String> = None;
    let mut name: Option<String> = None;
    let mut forge_root: Option<PathBuf> = None;
    let mut positionals: Vec<String> = Vec::new();
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        let (flag, inline) = match arg.split_once('=') {
            Some((lhs, rhs)) => (lhs, Some(rhs)),
            None => (arg.as_str(), None),
        };
        match flag {
            "-h" | "--help" if inline.is_none() => return Ok(Command::Help(HelpTopic::New)),
            "--list" if inline.is_none() => list = true,
            "--force" if inline.is_none() => force = true,
            "--dry-run" if inline.is_none() => dry_run = true,
            "--json" if inline.is_none() => json = true,
            "--template" => {
                let raw = take_flag_value(
                    args,
                    &mut idx,
                    inline,
                    720,
                    "--template requires a template identifier",
                    USAGE,
                )?;
                template_flag = Some(parse_non_empty_template_flag(raw, USAGE)?);
            }
            "--name" => {
                let raw = take_flag_value(
                    args,
                    &mut idx,
                    inline,
                    720,
                    "--name requires a project name argument",
                    USAGE,
                )?;
                name = Some(raw.to_owned());
            }
            "--forge-root" => {
                let raw = take_flag_value(
                    args,
                    &mut idx,
                    inline,
                    721,
                    "--forge-root requires a directory path argument",
                    USAGE,
                )?;
                forge_root = Some(PathBuf::from(raw));
            }
            other if other.starts_with('-') => {
                return Err(ForgeError::tooling(
                    722,
                    format!("unrecognized option for `forge new`: {arg}"),
                )
                .with_context(USAGE));
            }
            _ => positionals.push(arg.clone()),
        }
        idx += 1;
    }

    if list {
        if !positionals.is_empty()
            || template_flag.is_some()
            || name.is_some()
            || forge_root.is_some()
            || force
            || dry_run
        {
            return Err(ForgeError::tooling(
                723,
                "`--list` cannot be combined with template scaffolding arguments",
            )
            .with_context("usage: forge new --list [--json]"));
        }
        return Ok(Command::New(NewAction::List { json }));
    }

    finalize_new_create(
        template_flag,
        positionals,
        NewCreateFlags {
            name,
            forge_root,
            force,
            dry_run,
            json,
        },
        USAGE,
    )
}

fn parse_build_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge build [--path <dir>] [--release] [--json]";
    let Some((path, release, json)) = parse_workflow_flags(args, "build", USAGE)? else {
        return Ok(Command::Help(HelpTopic::Build));
    };
    Ok(Command::Build(BuildCliOptions {
        path,
        release,
        json,
    }))
}

fn parse_test_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge test [--path <dir>] [--release] [--json]";
    let Some((path, release, json)) = parse_workflow_flags(args, "test", USAGE)? else {
        return Ok(Command::Help(HelpTopic::Test));
    };
    Ok(Command::Test(TestCliOptions {
        path,
        release,
        json,
    }))
}

fn parse_check_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge check [--path <dir>] [--json]";
    let mut path = PathBuf::from(".");
    let mut path_set = false;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help(HelpTopic::Check)),
            "--json" => json = true,
            "--path" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    ForgeError::tooling(736, "--path requires a directory path argument")
                        .with_context(USAGE)
                })?;
                if value.trim().is_empty() {
                    return Err(ForgeError::tooling(
                        736,
                        "--path requires a non-empty directory path",
                    )
                    .with_context(USAGE));
                }
                path = PathBuf::from(value);
                path_set = true;
            }
            other if other.starts_with("--path=") => {
                let value = other.trim_start_matches("--path=");
                if value.trim().is_empty() {
                    return Err(ForgeError::tooling(
                        736,
                        "--path requires a non-empty directory path",
                    )
                    .with_context(USAGE));
                }
                path = PathBuf::from(value);
                path_set = true;
            }
            flag if flag.starts_with('-') => {
                return Err(ForgeError::tooling(
                    737,
                    format!("unrecognized option for `forge check`: {flag}"),
                )
                .with_context(USAGE));
            }
            positional => {
                if path_set {
                    return Err(ForgeError::tooling(
                        738,
                        format!("unexpected extra positional argument: {positional}"),
                    )
                    .with_context(USAGE));
                }
                path = PathBuf::from(positional);
                path_set = true;
            }
        }
        idx += 1;
    }

    Ok(Command::Check(CheckCliOptions { path, json }))
}

fn parse_bench_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge bench [--smoke] [--filter <substring>] [--warmup <n>] [--iterations <n>] [--json]";
    let mut smoke = false;
    let mut filter: Option<String> = None;
    let mut warmup: Option<usize> = None;
    let mut iterations: Option<usize> = None;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help(HelpTopic::Bench)),
            "--smoke" => smoke = true,
            "--json" => json = true,
            "--filter" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    ForgeError::tooling(739, "--filter requires a non-empty kernel substring")
                        .with_context(USAGE)
                })?;
                filter = Some(parse_non_empty_pattern(value, USAGE)?);
            }
            other if other.starts_with("--filter=") => {
                let value = other.trim_start_matches("--filter=");
                filter = Some(parse_non_empty_pattern(value, USAGE)?);
            }
            "--warmup" => {
                idx += 1;
                let raw = args.get(idx).ok_or_else(|| {
                    ForgeError::tooling(740, "--warmup requires a non-negative integer value")
                        .with_context(USAGE)
                })?;
                warmup = Some(parse_usize_flag("--warmup", raw, USAGE)?);
            }
            other if other.starts_with("--warmup=") => {
                let raw = other.trim_start_matches("--warmup=");
                warmup = Some(parse_usize_flag("--warmup", raw, USAGE)?);
            }
            "--iterations" => {
                idx += 1;
                let raw = args.get(idx).ok_or_else(|| {
                    ForgeError::tooling(741, "--iterations requires a positive integer value")
                        .with_context(USAGE)
                })?;
                let parsed = parse_usize_flag("--iterations", raw, USAGE)?;
                if parsed == 0 {
                    return Err(ForgeError::tooling(742, "--iterations must be at least 1")
                        .with_context(USAGE));
                }
                iterations = Some(parsed);
            }
            other if other.starts_with("--iterations=") => {
                let raw = other.trim_start_matches("--iterations=");
                let parsed = parse_usize_flag("--iterations", raw, USAGE)?;
                if parsed == 0 {
                    return Err(ForgeError::tooling(742, "--iterations must be at least 1")
                        .with_context(USAGE));
                }
                iterations = Some(parsed);
            }
            other => {
                return Err(ForgeError::tooling(
                    743,
                    format!("unrecognized option or argument for `forge bench`: {other}"),
                )
                .with_context(USAGE));
            }
        }
        idx += 1;
    }

    Ok(Command::Bench(BenchCliOptions {
        smoke,
        filter,
        warmup,
        iterations,
        json,
    }))
}

fn parse_non_empty_pattern(raw: &str, usage: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            ForgeError::tooling(739, "--filter requires a non-empty kernel substring")
                .with_context(usage),
        );
    }
    Ok(trimmed.to_owned())
}

fn parse_non_empty_pack_value(flag: &str, raw: &str, usage: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            ForgeError::tooling(744, format!("{flag} requires a non-empty value"))
                .with_context(usage),
        );
    }
    Ok(trimmed.to_owned())
}

fn take_pack_flag_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    inline_value: Option<&str>,
    usage: &str,
) -> Result<String> {
    let raw = if let Some(val) = inline_value {
        val
    } else {
        *idx += 1;
        args.get(*idx).map(String::as_str).ok_or_else(|| {
            ForgeError::tooling(744, format!("{flag} requires a value")).with_context(usage)
        })?
    };
    parse_non_empty_pack_value(flag, raw, usage)
}

fn parse_pack_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge pack [stage] [--binary <path>] [--output-dir <dir>] [--name <bundle>] [--version <semver>] [--license-file <path>] [--third-party-notices <path>] [--msix-publisher <pub>] [--msix-name <id>] [--with-sbom] [--sbom-workspace <dir>] [--deterministic-timestamp <iso>] [--json]";
    let mut opts = PackCliOptions::default();
    let mut idx = usize::from(args.first().map(String::as_str) == Some("stage"));

    while let Some(arg) = args.get(idx) {
        if matches!(arg.as_str(), "-h" | "--help") {
            return Ok(Command::Help(HelpTopic::Pack));
        }
        if arg == "--json" {
            opts.json = true;
            idx += 1;
            continue;
        }
        if arg == "--with-sbom" {
            opts.with_sbom = true;
            idx += 1;
            continue;
        }

        let (flag, inline_val) = match arg.split_once('=') {
            Some((lhs, rhs)) => (lhs, Some(rhs)),
            None => (arg.as_str(), None),
        };
        match flag {
            "--binary" => {
                opts.binaries.push(PathBuf::from(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?));
            }
            "--output-dir" => {
                opts.output_dir = Some(PathBuf::from(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?));
            }
            "--name" => {
                opts.name = Some(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?);
            }
            "--version" => {
                opts.version = Some(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?);
            }
            "--license-file" => {
                opts.license_file = Some(PathBuf::from(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?));
            }
            "--third-party-notices" => {
                opts.third_party_notices = Some(PathBuf::from(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?));
            }
            "--msix-publisher" => {
                opts.msix_publisher = Some(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?);
            }
            "--msix-name" => {
                opts.msix_name = Some(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?);
            }
            "--sbom-workspace" => {
                opts.sbom_workspace_root = Some(PathBuf::from(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?));
            }
            "--deterministic-timestamp" => {
                opts.sbom_deterministic_timestamp = Some(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?);
            }
            _ => {
                return Err(ForgeError::tooling(
                    745,
                    format!("unrecognized option or argument for `forge pack`: {arg}"),
                )
                .with_context(USAGE));
            }
        }
        idx += 1;
    }

    if opts.msix_publisher.is_some() != opts.msix_name.is_some() {
        return Err(ForgeError::tooling(
            746,
            "`--msix-publisher` and `--msix-name` must be supplied together for `forge pack`",
        )
        .with_context(USAGE));
    }

    Ok(Command::Pack(opts))
}

fn parse_sbom_args(args: &[String]) -> Result<Command> {
    const USAGE: &str = "usage: forge sbom [--out <path>] [--deterministic-timestamp <iso>] [--workspace <dir>] [--json]";
    let mut opts = SbomCliOptions::default();
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        if matches!(arg.as_str(), "-h" | "--help") {
            return Ok(Command::Help(HelpTopic::Sbom));
        }
        if arg == "--json" {
            opts.json = true;
            idx += 1;
            continue;
        }

        let (flag, inline_val) = match arg.split_once('=') {
            Some((lhs, rhs)) => (lhs, Some(rhs)),
            None => (arg.as_str(), None),
        };
        match flag {
            "--out" | "--output" => {
                opts.out = Some(PathBuf::from(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?));
            }
            "--deterministic-timestamp" => {
                opts.deterministic_timestamp = Some(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?);
            }
            "--workspace" | "--workspace-root" => {
                opts.workspace = Some(PathBuf::from(take_pack_flag_value(
                    args, &mut idx, flag, inline_val, USAGE,
                )?));
            }
            _ => {
                return Err(ForgeError::tooling(
                    750,
                    format!("unrecognized option or argument for `forge sbom`: {arg}"),
                )
                .with_context(USAGE));
            }
        }
        idx += 1;
    }

    Ok(Command::Sbom(opts))
}

fn parse_workflow_flags(
    args: &[String],
    subcommand: &str,
    usage: &str,
) -> Result<Option<(PathBuf, bool, bool)>> {
    let mut path = PathBuf::from(".");
    let mut path_set = false;
    let mut release = false;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--release" => release = true,
            "--json" => json = true,
            "--path" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    ForgeError::tooling(733, "--path requires a directory path argument")
                        .with_context(usage)
                })?;
                if value.trim().is_empty() {
                    return Err(ForgeError::tooling(
                        733,
                        "--path requires a non-empty directory path",
                    )
                    .with_context(usage));
                }
                path = PathBuf::from(value);
                path_set = true;
            }
            other if other.starts_with("--path=") => {
                let value = other.trim_start_matches("--path=");
                if value.trim().is_empty() {
                    return Err(ForgeError::tooling(
                        733,
                        "--path requires a non-empty directory path",
                    )
                    .with_context(usage));
                }
                path = PathBuf::from(value);
                path_set = true;
            }
            flag if flag.starts_with('-') => {
                return Err(ForgeError::tooling(
                    734,
                    format!("unrecognized option for `forge {subcommand}`: {flag}"),
                )
                .with_context(usage));
            }
            positional => {
                if path_set {
                    return Err(ForgeError::tooling(
                        735,
                        format!("unexpected extra positional argument: {positional}"),
                    )
                    .with_context(usage));
                }
                path = PathBuf::from(positional);
                path_set = true;
            }
        }
        idx += 1;
    }

    Ok(Some((path, release, json)))
}

fn parse_u32_flag(flag: &str, raw: &str, usage: &str) -> Result<u32> {
    raw.parse::<u32>().map_err(|err| {
        ForgeError::tooling(732, format!("invalid {flag} value: {raw}"))
            .with_context(usage)
            .with_source(err)
    })
}

fn parse_u64_flag(flag: &str, raw: &str, usage: &str) -> Result<u64> {
    raw.parse::<u64>().map_err(|err| {
        ForgeError::tooling(727, format!("invalid {flag} value: {raw}"))
            .with_context(usage)
            .with_source(err)
    })
}

fn parse_usize_flag(flag: &str, raw: &str, usage: &str) -> Result<usize> {
    raw.parse::<usize>().map_err(|err| {
        ForgeError::tooling(728, format!("invalid {flag} value: {raw}"))
            .with_context(usage)
            .with_source(err)
    })
}

/// Renders formatted version information for `forge --version`.
pub fn render_version() -> String {
    let info = WorkspaceInfo::current();
    format!(
        "forge {} ({}, target={}, ref={})\n",
        info.workspace_version(),
        info.codename(),
        info.primary_target(),
        info.reference_runtime()
    )
}

const HELP_INIT: &str = "Usage:\n\
   forge init [--kind <kind>] [--name <name>] [--dir <path>] [--tier <tier>] [--force] [--dry-run] [--json]\n\
 \n\
 Initializes a validated `forge.toml` project manifest (`[project]`, `[runtime]`,\n\
 `[packaging]`) with strict Windows reserved-name and path-traversal checks.\n\
 \n\
 Options:\n\
   --kind <kind>   Project kind: managed-console, native-web, native-service, desktop-app, cli-tool\n\
   --name <name>   Project identifier (default: inferred from target directory)\n\
   --dir <path>    Target directory for forge.toml (default: current directory)\n\
   --tier <tier>   Execution tier: tier0, tier1, tier2 (default: tier0)\n\
   --force         Overwrite an existing forge.toml\n\
   --dry-run       Validate and preview forge.toml without writing to disk\n\
   --json          Emit deterministic machine-readable JSON output\n";

const HELP_CLEAN: &str = "Usage:\n\
   forge clean [--dir <path>] [--staged-only] [--dry-run] [--json]\n\
 \n\
 Removes ONLY known FORGE output directories (`dist`, `staging`, `.forge-cache`,\n\
 and `target` unless `--staged-only`) strictly verified as canonical descendants\n\
 of `--dir` (rejecting symlinks, junctions, and escaping paths).\n\
 \n\
 Options:\n\
   --dir <path>    Target directory to clean (default: current directory)\n\
   --staged-only   Remove only dist, staging, and .forge-cache (preserve target)\n\
   --dry-run       Report planned removals and reclaimable bytes without deleting\n\
   --json          Emit deterministic machine-readable JSON output\n";

const HELP_DOCTOR: &str = "Usage:\n\
   forge doctor [--json]\n\
 \n\
 Probes host OS/architecture, rustc/cargo toolchains, installed .NET SDKs\n\
 (checking for .NET 10 LTS), and FORGE execution plane readiness.\n";

const HELP_COMPAT: &str = "Usage:\n\
   forge compat [--json]\n\
 \n\
 Reports FORGE's honest, evidence-backed compatibility coverage across\n\
 L1-L4 tiers and explicitly lists unsupported runtime areas.\n";

const HELP_INFO: &str = "Usage:\n\
   forge info [--path <dir>] [--json]\n\
 \n\
 Displays a fast structured overview of a FORGE workspace including version,\n\
 license (PolyForm-Noncommercial-1.0.0), crate counts grouped by layer,\n\
 and all available CLI subcommands.\n\
 \n\
 Options:\n\
   --path <dir>  Target FORGE workspace directory (default: auto-discovered)\n\
   --json        Emit deterministic machine-readable JSON output\n";

const HELP_AUDIT: &str = "Usage:\n\
   forge audit [--path <dir>] [--json]\n\
 \n\
 Runs deterministic licensing and architectural compliance checks on a FORGE\n\
 workspace (root LICENSE & Required Notice, THIRD_PARTY_NOTICES.txt,\n\
 workspace crate licenses, forge-win32 Windows isolation, runtime/desktop\n\
 plane separation, and internal dependency edge metrics).\n\
 \n\
 Options:\n\
   --path <dir>  Target FORGE workspace directory (default: auto-discovered)\n\
   --json        Emit deterministic machine-readable JSON output\n";

const HELP_INSPECT: &str = "Usage:\n\
   forge inspect <path-to-dll> [--disasm] [--json]\n\
 \n\
 Options:\n\
   --disasm  Decode and include CIL instructions for each method body\n\
   --json    Emit deterministic machine-readable JSON output\n";

const HELP_RUN: &str = "Usage:\n\
   forge run <path-to-dll> [--interpreter|--jit|--tiered|--tier2] [--hot-threshold <n>] [--max-steps <n>] [--max-depth <n>] [--json]\n\
 \n\
 Options:\n\
   --interpreter        Execute strictly on the Tier 0 reference CIL interpreter (default)\n\
   --jit                Eagerly JIT-compile eligible methods to Windows x64 with interpreter fallback\n\
   --tiered             Run Tier 0 -> Tier 1 custom Windows x64 JIT hot-method promotion\n\
   --tier2              Run Tier 0 -> Tier 2 optimizing custom Windows x64 JIT hot-method promotion\n\
                        (standalone or combined with --tiered / --hot-threshold <n>)\n\
   --hot-threshold <n>  Call count threshold for native JIT promotion under --tiered or --tier2 (default: 4)\n\
   --max-steps <n>      Maximum CIL instruction execution budget\n\
   --max-depth <n>      Maximum managed call stack depth\n\
   --json               Capture stdout and emit structured execution, GC, and tiered JIT stats JSON\n";

const HELP_NEW: &str = "Usage:\n\
   forge new --list [--json]\n\
   forge new [--template] <template> <output-dir> [--name <name>] [--forge-root <path>] [--force] [--dry-run] [--json]\n\
 \n\
 Templates:\n\
   managed-console  Minimal .NET 10.0 C# console app executable on ForgeCLR\n\
   native-service   Rust-native service (forge-config, forge-logging, forge-di, forge-hosting)\n\
   native-web       Rust-native HTTP web service (ObservabilityMiddleware /metrics, RequestIdMiddleware, CompressionMiddleware, health probes)\n\
   native-desktop   Windows 11 Direct2D/DirectWrite Fluent 2 desktop app (ADR-004)\n\
   cli-tool         Rust-native CLI tool built on forge-foundation with structured errors & JSON output\n\
   desktop-app      Windows 11 Direct2D/DirectWrite Fluent 2 desktop app with forge.toml manifest & theme/backdrop hooks\n\
 \n\
 Options:\n\
   --list               List available templates and descriptions\n\
   --template <id>      Explicitly specify the project template identifier\n\
   --name <name>        Override the generated project/package name\n\
   --forge-root <path>  Local FORGE workspace root for native path dependencies\n\
   --force              Allow scaffolding into an existing non-empty directory\n\
   --dry-run            Preview planned files and byte counts without writing to disk\n\
   --json               Emit deterministic machine-readable JSON output\n";

const HELP_BUILD: &str = "Usage:\n\
   forge build [--path <dir>] [--release] [--json]\n\
 \n\
 Auto-detects project kind (`Cargo.toml` -> Rust-native via `cargo build`,\n\
 `*.csproj` -> Managed .NET via `dotnet build`), executes the build, and\n\
 reports exit status, project kind, and discovered output artifacts.\n\
 \n\
 Options:\n\
   --path <dir>  Target project directory (default: current directory)\n\
   --release     Build with release optimizations (`--release` / `-c Release`)\n\
   --json        Emit deterministic machine-readable JSON output\n";

const HELP_TEST: &str = "Usage:\n\
   forge test [--path <dir>] [--release] [--json]\n\
 \n\
 Auto-detects project kind (`Cargo.toml` -> `cargo test`, `*.csproj` ->\n\
 `dotnet test`), executes tests, and reports a structured summary.\n\
 \n\
 Options:\n\
   --path <dir>  Target project directory (default: current directory)\n\
   --release     Execute tests in release profile (`--release` / `-c Release`)\n\
   --json        Emit deterministic machine-readable JSON output\n";

const HELP_CHECK: &str = "Usage:\n\
   forge check [--path <dir>] [--json]\n\
 \n\
 Auto-detects project kind (`Cargo.toml` -> `cargo fmt --check` +\n\
 `cargo clippy --all-targets -- -D warnings`, `*.csproj` ->\n\
 `dotnet build --no-incremental --warnaserror`) and reports per-step results.\n\
 \n\
 Options:\n\
   --path <dir>  Target project directory (default: current directory)\n\
   --json        Emit deterministic machine-readable JSON output\n";

const HELP_BENCH: &str = "Usage:\n\
   forge bench [--smoke] [--filter <substring>] [--warmup <n>] [--iterations <n>] [--json]\n\
 \n\
 Plans and invokes `cargo run --release -p forge-bench -- ...` from the FORGE\n\
 workspace root and forwards structured Tier 0 / Tier 1 / Tier 2 benchmark results\n\
 across all 11 deterministic .NET 10 JIT benchmark kernels.\n\
 \n\
 Options:\n\
   --smoke                Use compact inputs and low iteration counts for fast checks\n\
   --filter <substring>   Run only kernels whose name contains <substring>\n\
   --warmup <n>           Override untimed warmup iterations per kernel\n\
   --iterations <n>       Override timed measurement iterations per kernel (>= 1)\n\
   --json                 Emit deterministic machine-readable JSON output\n";

const HELP_PACK: &str = "Usage:\n\
   forge pack [stage] [--binary <path>] [--output-dir <dir>] [--name <bundle>] [--version <semver>] [--license-file <path>] [--third-party-notices <path>] [--msix-publisher <pub>] [--msix-name <id>] [--with-sbom] [--sbom-workspace <dir>] [--deterministic-timestamp <iso>] [--json]\n\
 \n\
 Plans and invokes `cargo run -p forge-pack -- stage ...` from the FORGE\n\
 workspace root to stage binaries, validate LICENSE/THIRD_PARTY_NOTICES.txt,\n\
 optionally generate AppxManifest.xml and SPDX 2.3 sbom.spdx.json, seal a\n\
 deterministic .zip + SHA256SUMS.txt, and self-verify the release bundle.\n\
 \n\
 Options:\n\
   --binary <path>                  Executable binary to stage into bin/ (repeatable; defaults to current forge binary)\n\
   --output-dir <dir>               Output directory for <name>-<version>.zip and SHA256SUMS.txt (default: <workspace>/dist)\n\
   --name <bundle>                  Release bundle package name (default: forge-win11-x64)\n\
   --version <semver>               Release semantic version (default: workspace version)\n\
   --license-file <path>            Authoritative LICENSE file (default: <workspace>/LICENSE)\n\
   --third-party-notices <path>     Third-party notices file (default: <workspace>/THIRD_PARTY_NOTICES.txt)\n\
   --msix-publisher <pub>           Optional MSIX Identity Publisher (CN=...; paired with --msix-name)\n\
   --msix-name <id>                 Optional MSIX Identity Name (paired with --msix-publisher)\n\
   --with-sbom                      Include deterministic SPDX 2.3 sbom.spdx.json in the staged bundle\n\
   --sbom-workspace <dir>           Optional Cargo workspace root used when generating sbom.spdx.json\n\
   --deterministic-timestamp <iso>  Deterministic UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ) for SBOM generation\n\
   --json                           Emit deterministic machine-readable JSON output\n";

const HELP_SBOM: &str = "Usage:\n\
   forge sbom [--out <path>] [--deterministic-timestamp <iso>] [--workspace <dir>] [--json]\n\
 \n\
 Plans and invokes `cargo run -p forge-pack -- sbom ...` from the FORGE\n\
 workspace root to emit a byte-for-byte deterministic SPDX 2.3 JSON Software\n\
 Bill of Materials from Cargo.lock, workspace metadata, and THIRD_PARTY_NOTICES.txt.\n\
 \n\
 Options:\n\
   --out <path>                     Write SPDX 2.3 JSON to <path> instead of printing it to stdout\n\
   --deterministic-timestamp <iso>  Deterministic UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ)\n\
   --workspace <dir>                Target Cargo workspace directory (default: FORGE workspace root)\n\
   --json                           Emit structured machine-readable JSON summary output\n";

/// Renders help text for the requested [`HelpTopic`].
pub fn render_help(topic: HelpTopic) -> String {
    match topic {
        HelpTopic::General => format!(
            "FORGE Unified CLI & Developer SDK ({version})\n\
             \n\
             Usage:\n\
               forge <command> [options]\n\
               forge --version\n\
               forge --help\n\
             \n\
             Commands:\n\
               init     Initialize a validated forge.toml project manifest (--dry-run supported)\n\
               clean    Safely clean known FORGE output directories (dist, staging, .forge-cache, target)\n\
               doctor   Probe Rust, Cargo, .NET 10 SDK, and FORGE execution plane readiness\n\
               compat   Display honest, evidence-backed .NET 10 LTS compatibility coverage\n\
               info     Display fast workspace version, license, layer crate counts, and CLI subcommands\n\
               audit    Run deterministic licensing and architectural compliance checks on a FORGE workspace\n\
               new      List or scaffold managed and Rust-native FORGE project templates\n\
               build    Auto-detect and build a Rust-native (Cargo.toml) or managed .NET (*.csproj) project\n\
               test     Auto-detect and run tests for a Rust-native (Cargo.toml) or managed .NET (*.csproj) project\n\
               check    Auto-detect and run formatting/lint verification (cargo fmt + clippy / dotnet warnaserror)\n\
               bench    Run the ForgeCLR Tier 0 vs Tier 1 vs Tier 2 x64 JIT benchmark suite (forge-bench)\n\
               pack     Stage, seal, and self-verify a deterministic release bundle (forge-pack)\n\
               sbom     Generate a deterministic SPDX 2.3 JSON SBOM for the workspace (forge-pack sbom)\n\
               inspect  Inspect ECMA-335 PE/CLI metadata and optional CIL disassembly\n\
               run      Execute a managed .NET 10 assembly independently on ForgeCLR\n\
               help     Show detailed help for a subcommand\n\
             \n\
             Run `forge help <command>` for subcommand options.\n",
            version = WorkspaceInfo::current().workspace_version()
        ),
        HelpTopic::Init => String::from(HELP_INIT),
        HelpTopic::Clean => String::from(HELP_CLEAN),
        HelpTopic::Doctor => String::from(HELP_DOCTOR),
        HelpTopic::Compat => String::from(HELP_COMPAT),
        HelpTopic::Info => String::from(HELP_INFO),
        HelpTopic::Audit => String::from(HELP_AUDIT),
        HelpTopic::Inspect => String::from(HELP_INSPECT),
        HelpTopic::Run => String::from(HELP_RUN),
        HelpTopic::New => String::from(HELP_NEW),
        HelpTopic::Build => String::from(HELP_BUILD),
        HelpTopic::Test => String::from(HELP_TEST),
        HelpTopic::Check => String::from(HELP_CHECK),
        HelpTopic::Bench => String::from(HELP_BENCH),
        HelpTopic::Pack => String::from(HELP_PACK),
        HelpTopic::Sbom => String::from(HELP_SBOM),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_top_level_and_subcommands() -> Result<()> {
        assert_eq!(
            parse_args::<[&str; 0], &str>([])?,
            Command::Help(HelpTopic::General)
        );
        assert_eq!(parse_args(["--help"])?, Command::Help(HelpTopic::General));
        assert_eq!(parse_args(["--version"])?, Command::Version);
        assert_eq!(
            parse_args(["help", "doctor"])?,
            Command::Help(HelpTopic::Doctor)
        );
        assert_eq!(
            parse_args(["doctor", "--json"])?,
            Command::Doctor(DoctorOptions { json: true })
        );
        assert_eq!(
            parse_args(["compat"])?,
            Command::Compat(CompatOptions { json: false })
        );
        assert_eq!(
            parse_args(["inspect", "--disasm", "sample.dll", "--json"])?,
            Command::Inspect(InspectCliOptions {
                path: PathBuf::from("sample.dll"),
                disasm: true,
                json: true,
            })
        );

        let run_cmd = parse_args([
            "run",
            "app.dll",
            "--max-steps",
            "12345",
            "--max-depth=64",
            "--json",
        ])?;
        assert_eq!(
            run_cmd,
            Command::Run(RunCliOptions {
                path: PathBuf::from("app.dll"),
                config: ExecutionConfig::default()
                    .with_max_steps(12_345)
                    .with_max_call_depth(64),
                execution_mode: ExecutionMode::InterpreterOnly,
                json: true,
            })
        );

        assert_eq!(
            parse_args(["new", "--list", "--json"])?,
            Command::New(NewAction::List { json: true })
        );
        assert_eq!(
            parse_args([
                "new",
                "native-web",
                "out/web",
                "--name",
                "demo-web",
                "--forge-root=C:/forge",
                "--force",
                "--json"
            ])?,
            Command::New(NewAction::Create(NewCreateOptions {
                template: String::from("native-web"),
                output_dir: PathBuf::from("out/web"),
                name: Some(String::from("demo-web")),
                forge_root: Some(PathBuf::from("C:/forge")),
                force: true,
                dry_run: false,
                json: true,
            }))
        );
        assert_eq!(
            parse_args(["build"])?,
            Command::Build(BuildCliOptions::default())
        );
        assert_eq!(
            parse_args(["build", "--path", "demo/app", "--release", "--json"])?,
            Command::Build(BuildCliOptions {
                path: PathBuf::from("demo/app"),
                release: true,
                json: true,
            })
        );
        assert_eq!(
            parse_args(["test", "--path=demo/svc", "--release"])?,
            Command::Test(TestCliOptions {
                path: PathBuf::from("demo/svc"),
                release: true,
                json: false,
            })
        );
        assert_eq!(
            parse_args(["help", "build"])?,
            Command::Help(HelpTopic::Build)
        );
        assert_eq!(
            parse_args(["help", "test"])?,
            Command::Help(HelpTopic::Test)
        );
        Ok(())
    }

    #[test]
    fn parses_new_template_flag_variants() -> Result<()> {
        assert_eq!(
            parse_args(["new", "--template", "native-web", "out/web-flag", "--json"])?,
            Command::New(NewAction::Create(NewCreateOptions {
                template: String::from("native-web"),
                output_dir: PathBuf::from("out/web-flag"),
                name: None,
                forge_root: None,
                force: false,
                dry_run: false,
                json: true,
            }))
        );
        assert_eq!(
            parse_args(["new", "--template=native-web", "out/web-eq", "--dry-run"])?,
            Command::New(NewAction::Create(NewCreateOptions {
                template: String::from("native-web"),
                output_dir: PathBuf::from("out/web-eq"),
                name: None,
                forge_root: None,
                force: false,
                dry_run: true,
                json: false,
            }))
        );
        Ok(())
    }

    #[test]
    fn parses_init_and_clean_subcommands() -> Result<()> {
        assert_eq!(
            parse_args([
                "init",
                "--kind",
                "cli-tool",
                "--name",
                "my-tool",
                "--dir=out/tool",
                "--tier",
                "tier2",
                "--dry-run",
                "--json"
            ])?,
            Command::Init(InitCliOptions {
                kind: Some(String::from("cli-tool")),
                name: Some(String::from("my-tool")),
                dir: Some(PathBuf::from("out/tool")),
                tier: Some(String::from("tier2")),
                force: false,
                dry_run: true,
                json: true,
            })
        );
        assert_eq!(
            parse_args([
                "clean",
                "--dir",
                "work",
                "--staged-only",
                "--dry-run",
                "--json"
            ])?,
            Command::Clean(CleanCliOptions {
                dir: Some(PathBuf::from("work")),
                staged_only: true,
                dry_run: true,
                json: true,
            })
        );
        assert_eq!(
            parse_args(["help", "init"])?,
            Command::Help(HelpTopic::Init)
        );
        assert_eq!(
            parse_args(["help", "clean"])?,
            Command::Help(HelpTopic::Clean)
        );
        Ok(())
    }

    #[test]
    fn parses_run_execution_mode_flags() -> Result<()> {
        let jit_cmd = parse_args(["run", "--jit", "app.dll"])?;
        assert_eq!(
            jit_cmd,
            Command::Run(RunCliOptions {
                path: PathBuf::from("app.dll"),
                config: ExecutionConfig::default(),
                execution_mode: ExecutionMode::JitWithInterpreterFallback,
                json: false,
            })
        );

        let tiered_cmd = parse_args(["run", "--tiered", "--hot-threshold", "2", "app.dll"])?;
        assert_eq!(
            tiered_cmd,
            Command::Run(RunCliOptions {
                path: PathBuf::from("app.dll"),
                config: ExecutionConfig::default(),
                execution_mode: ExecutionMode::TieredJit(TieredConfig::new(2)),
                json: false,
            })
        );

        let tiered_default_cmd = parse_args(["run", "--tiered", "app.dll"])?;
        assert_eq!(
            tiered_default_cmd,
            Command::Run(RunCliOptions {
                path: PathBuf::from("app.dll"),
                config: ExecutionConfig::default(),
                execution_mode: ExecutionMode::TieredJit(TieredConfig::new(
                    DEFAULT_HOT_CALL_THRESHOLD
                )),
                json: false,
            })
        );

        let tier2_standalone_cmd = parse_args(["run", "--tier2", "app.dll"])?;
        assert_eq!(
            tier2_standalone_cmd,
            Command::Run(RunCliOptions {
                path: PathBuf::from("app.dll"),
                config: ExecutionConfig::default(),
                execution_mode: ExecutionMode::TieredJit(
                    TieredConfig::new(DEFAULT_HOT_CALL_THRESHOLD)
                        .with_opt_level(OptLevel::Tier2Optimizing)
                ),
                json: false,
            })
        );

        let tier2_with_threshold_cmd =
            parse_args(["run", "--tier2", "--hot-threshold", "2", "app.dll"])?;
        assert_eq!(
            tier2_with_threshold_cmd,
            Command::Run(RunCliOptions {
                path: PathBuf::from("app.dll"),
                config: ExecutionConfig::default(),
                execution_mode: ExecutionMode::TieredJit(
                    TieredConfig::new(2).with_opt_level(OptLevel::Tier2Optimizing)
                ),
                json: false,
            })
        );

        let tier2_with_tiered_cmd =
            parse_args(["run", "--tiered", "--tier2", "--hot-threshold=3", "app.dll"])?;
        assert_eq!(
            tier2_with_tiered_cmd,
            Command::Run(RunCliOptions {
                path: PathBuf::from("app.dll"),
                config: ExecutionConfig::default(),
                execution_mode: ExecutionMode::TieredJit(
                    TieredConfig::new(3).with_opt_level(OptLevel::Tier2Optimizing)
                ),
                json: false,
            })
        );
        assert_eq!(
            parse_args(["build"])?,
            Command::Build(BuildCliOptions::default())
        );
        assert_eq!(
            parse_args(["build", "--path", "demo/app", "--release", "--json"])?,
            Command::Build(BuildCliOptions {
                path: PathBuf::from("demo/app"),
                release: true,
                json: true,
            })
        );
        assert_eq!(
            parse_args(["test", "--path=demo/svc", "--release"])?,
            Command::Test(TestCliOptions {
                path: PathBuf::from("demo/svc"),
                release: true,
                json: false,
            })
        );
        assert_eq!(
            parse_args(["help", "build"])?,
            Command::Help(HelpTopic::Build)
        );
        assert_eq!(
            parse_args(["help", "test"])?,
            Command::Help(HelpTopic::Test)
        );
        Ok(())
    }

    #[test]
    fn parses_check_and_bench_subcommands() -> Result<()> {
        assert_eq!(
            parse_args(["check"])?,
            Command::Check(CheckCliOptions::default())
        );
        assert_eq!(
            parse_args(["check", "--path", "demo/app", "--json"])?,
            Command::Check(CheckCliOptions {
                path: PathBuf::from("demo/app"),
                json: true,
            })
        );
        assert_eq!(
            parse_args(["check", "--path=demo/svc"])?,
            Command::Check(CheckCliOptions {
                path: PathBuf::from("demo/svc"),
                json: false,
            })
        );
        assert_eq!(
            parse_args([
                "bench",
                "--smoke",
                "--filter",
                "fib",
                "--warmup",
                "1",
                "--iterations=4",
                "--json"
            ])?,
            Command::Bench(BenchCliOptions {
                smoke: true,
                filter: Some(String::from("fib")),
                warmup: Some(1),
                iterations: Some(4),
                json: true,
            })
        );
        assert_eq!(
            parse_args(["help", "check"])?,
            Command::Help(HelpTopic::Check)
        );
        assert_eq!(
            parse_args(["help", "bench"])?,
            Command::Help(HelpTopic::Bench)
        );
        assert_eq!(
            parse_args(["help", "pack"])?,
            Command::Help(HelpTopic::Pack)
        );
        assert_eq!(
            parse_args(["pack"])?,
            Command::Pack(PackCliOptions::default())
        );
        assert_eq!(
            parse_args([
                "pack",
                "--binary",
                "bin/forge.exe",
                "--output-dir=dist/out",
                "--name",
                "forge-release",
                "--version=0.2.0",
                "--license-file",
                "LICENSE",
                "--third-party-notices=THIRD_PARTY_NOTICES.txt",
                "--msix-publisher",
                "CN=FORGE",
                "--msix-name=Forge.App",
                "--json"
            ])?,
            Command::Pack(PackCliOptions {
                binaries: vec![PathBuf::from("bin/forge.exe")],
                output_dir: Some(PathBuf::from("dist/out")),
                name: Some(String::from("forge-release")),
                version: Some(String::from("0.2.0")),
                license_file: Some(PathBuf::from("LICENSE")),
                third_party_notices: Some(PathBuf::from("THIRD_PARTY_NOTICES.txt")),
                msix_publisher: Some(String::from("CN=FORGE")),
                msix_name: Some(String::from("Forge.App")),
                with_sbom: false,
                sbom_workspace_root: None,
                sbom_deterministic_timestamp: None,
                json: true,
            })
        );
        Ok(())
    }

    #[test]
    fn parses_pack_stage_and_sbom_subcommands() -> Result<()> {
        assert_eq!(
            parse_args([
                "pack",
                "stage",
                "--with-sbom",
                "--sbom-workspace=repo/forge",
                "--deterministic-timestamp",
                "2026-06-01T00:00:00Z",
                "--json"
            ])?,
            Command::Pack(PackCliOptions {
                with_sbom: true,
                sbom_workspace_root: Some(PathBuf::from("repo/forge")),
                sbom_deterministic_timestamp: Some(String::from("2026-06-01T00:00:00Z")),
                json: true,
                ..PackCliOptions::default()
            })
        );
        assert_eq!(
            parse_args(["help", "sbom"])?,
            Command::Help(HelpTopic::Sbom)
        );
        assert_eq!(
            parse_args(["sbom"])?,
            Command::Sbom(SbomCliOptions::default())
        );
        assert_eq!(
            parse_args([
                "sbom",
                "--out",
                "dist/sbom.spdx.json",
                "--deterministic-timestamp=2026-06-01T00:00:00Z",
                "--workspace",
                "repo/forge",
                "--json"
            ])?,
            Command::Sbom(SbomCliOptions {
                out: Some(PathBuf::from("dist/sbom.spdx.json")),
                deterministic_timestamp: Some(String::from("2026-06-01T00:00:00Z")),
                workspace: Some(PathBuf::from("repo/forge")),
                json: true,
            })
        );
        Ok(())
    }

    #[test]
    fn parses_info_and_audit_subcommands() -> Result<()> {
        assert_eq!(
            parse_args(["help", "info"])?,
            Command::Help(HelpTopic::Info)
        );
        assert_eq!(
            parse_args(["help", "audit"])?,
            Command::Help(HelpTopic::Audit)
        );
        assert_eq!(
            parse_args(["help", "help"])?,
            Command::Help(HelpTopic::General)
        );
        assert_eq!(
            parse_args(["info"])?,
            Command::Info(InfoCliOptions::default())
        );
        assert_eq!(
            parse_args(["info", "--path", "repo/forge", "--json"])?,
            Command::Info(InfoCliOptions {
                path: Some(PathBuf::from("repo/forge")),
                json: true,
            })
        );
        assert_eq!(
            parse_args(["audit"])?,
            Command::Audit(AuditCliOptions::default())
        );
        assert_eq!(
            parse_args(["audit", "--path=repo/forge", "--json"])?,
            Command::Audit(AuditCliOptions {
                path: Some(PathBuf::from("repo/forge")),
                json: true,
            })
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_cli_invocations() {
        assert!(parse_args(["unknown-cmd"]).is_err());
        assert!(parse_args(["doctor", "--bogus"]).is_err());
        assert!(parse_args(["compat", "--bogus"]).is_err());
        assert!(parse_args(["inspect"]).is_err());
        assert!(parse_args(["inspect", "a.dll", "b.dll"]).is_err());
        assert!(parse_args(["run"]).is_err());
        assert!(parse_args(["run", "app.dll", "--max-steps", "abc"]).is_err());
        assert!(parse_args(["run", "app.dll", "--max-depth"]).is_err());
        assert!(parse_args(["run", "app.dll", "--jit", "--tiered"]).is_err());
        assert!(parse_args(["run", "app.dll", "--jit", "--tier2"]).is_err());
        assert!(parse_args(["run", "app.dll", "--interpreter", "--jit"]).is_err());
        assert!(parse_args(["run", "app.dll", "--interpreter", "--tier2"]).is_err());
        assert!(parse_args(["run", "app.dll", "--hot-threshold", "2"]).is_err());
        assert!(parse_args(["run", "app.dll", "--jit", "--hot-threshold=2"]).is_err());
        assert!(parse_args(["run", "app.dll", "--tiered", "--hot-threshold", "xyz"]).is_err());
        assert!(parse_args(["run", "app.dll", "--tier2", "--hot-threshold", "xyz"]).is_err());
        assert!(parse_args(["new"]).is_err());
        assert!(parse_args(["new", "managed-console"]).is_err());
        assert!(parse_args(["new", "--template"]).is_err());
        assert!(parse_args(["new", "--template=", "out/web"]).is_err());
        assert!(parse_args(["new", "--template", "native-web"]).is_err());
        assert!(parse_args(["new", "--list", "managed-console"]).is_err());
        assert!(parse_args(["new", "--list", "--template", "native-web"]).is_err());
        assert!(parse_args(["build", "--bogus"]).is_err());
        assert!(parse_args(["build", "--path"]).is_err());
        assert!(parse_args(["build", "--path="]).is_err());
        assert!(parse_args(["test", "--bogus"]).is_err());
        assert!(parse_args(["test", "--path"]).is_err());
        assert!(parse_args(["test", "dir1", "dir2"]).is_err());
        assert!(parse_args(["check", "--bogus"]).is_err());
        assert!(parse_args(["check", "--path"]).is_err());
        assert!(parse_args(["check", "--path="]).is_err());
        assert!(parse_args(["check", "dir1", "dir2"]).is_err());
        assert!(parse_args(["bench", "--bogus"]).is_err());
        assert!(parse_args(["bench", "extra_positional"]).is_err());
        assert!(parse_args(["bench", "--filter"]).is_err());
        assert!(parse_args(["bench", "--filter="]).is_err());
        assert!(parse_args(["bench", "--filter", "   "]).is_err());
        assert!(parse_args(["bench", "--warmup"]).is_err());
        assert!(parse_args(["bench", "--warmup="]).is_err());
        assert!(parse_args(["bench", "--warmup", "abc"]).is_err());
        assert!(parse_args(["bench", "--iterations"]).is_err());
        assert!(parse_args(["bench", "--iterations="]).is_err());
        assert!(parse_args(["bench", "--iterations", "abc"]).is_err());
        assert!(parse_args(["bench", "--iterations", "0"]).is_err());
        assert!(parse_args(["bench", "--iterations=0"]).is_err());
        assert!(parse_args(["pack", "--bogus"]).is_err());
        assert!(parse_args(["pack", "--binary"]).is_err());
        assert!(parse_args(["pack", "--binary="]).is_err());
        assert!(parse_args(["pack", "--output-dir"]).is_err());
        assert!(parse_args(["pack", "--name="]).is_err());
        assert!(parse_args(["pack", "--msix-publisher", "CN=FORGE"]).is_err());
        assert!(parse_args(["pack", "--msix-name", "Forge.App"]).is_err());
        assert!(parse_args(["sbom", "--bogus"]).is_err());
        assert!(parse_args(["sbom", "--out"]).is_err());
        assert!(parse_args(["sbom", "--out="]).is_err());
        assert!(parse_args(["sbom", "--deterministic-timestamp"]).is_err());
        assert!(parse_args(["info", "--bogus"]).is_err());
        assert!(parse_args(["info", "--path"]).is_err());
        assert!(parse_args(["info", "--path="]).is_err());
        assert!(parse_args(["info", "dir1", "dir2"]).is_err());
        assert!(parse_args(["audit", "--bogus"]).is_err());
        assert!(parse_args(["audit", "--path"]).is_err());
        assert!(parse_args(["audit", "--path="]).is_err());
        assert!(parse_args(["audit", "dir1", "dir2"]).is_err());
        assert!(parse_args(["help", "unknown"]).is_err());
    }

    #[test]
    fn help_and_version_output_is_informative() {
        let ver = render_version();
        assert!(ver.contains("forge "));
        assert!(ver.contains("FORGE"));
        assert!(ver.contains(".NET 10 LTS"));

        let general = render_help(HelpTopic::General);
        for cmd in ALL_SUBCOMMANDS {
            assert!(
                general.contains(cmd),
                "expected `{cmd}` in general forge --help output"
            );
        }

        for topic in [
            HelpTopic::General,
            HelpTopic::Init,
            HelpTopic::Clean,
            HelpTopic::Doctor,
            HelpTopic::Compat,
            HelpTopic::Info,
            HelpTopic::Audit,
            HelpTopic::Inspect,
            HelpTopic::Run,
            HelpTopic::New,
            HelpTopic::Build,
            HelpTopic::Test,
            HelpTopic::Check,
            HelpTopic::Bench,
            HelpTopic::Pack,
            HelpTopic::Sbom,
        ] {
            let text = render_help(topic);
            assert!(text.contains("Usage:"));
        }
    }
}
