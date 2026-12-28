//! Implementation of `forge new` project template listing and scaffolding.

use core::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use forge_foundation::{ExecutionPlane, ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::cli::NewCreateOptions;
use crate::manifest::{
    ForgeManifest, ManifestProjectKind, RuntimeTier, validate_project_name,
    validate_target_path_safety,
};

/// Built-in FORGE project template identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TemplateKind {
    /// Minimal `.NET 10.0` C# console application runnable on `ForgeCLR`.
    ManagedConsole,
    /// Idiomatic Rust-native hosted service (`forge-config`, `forge-logging`, `forge-di`, `forge-hosting`).
    NativeService,
    /// Idiomatic Rust-native HTTP web service (`forge-web`, `forge-http`, `forge-telemetry`, `forge-di`, `forge-hosting`).
    NativeWeb,
    /// Idiomatic Windows 11 Direct2D/DirectWrite Fluent 2 desktop application (`forge-ui-core`, `forge-ui-fluent`, `forge-ui-d2d`).
    NativeDesktop,
    /// Idiomatic Rust-native command-line tool built on `forge-foundation` with `forge.toml`.
    CliTool,
    /// Windows 11 Direct2D/DirectWrite Fluent 2 desktop application with `forge.toml` and theme/backdrop hooks.
    DesktopApp,
}

impl TemplateKind {
    /// Returns all supported built-in templates in canonical display order.
    pub const fn all() -> [Self; 6] {
        [
            Self::ManagedConsole,
            Self::NativeService,
            Self::NativeWeb,
            Self::NativeDesktop,
            Self::CliTool,
            Self::DesktopApp,
        ]
    }

    /// Parses a template identifier string.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] if `value` does not match a known template.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "managed-console" => Ok(Self::ManagedConsole),
            "native-service" => Ok(Self::NativeService),
            "native-web" => Ok(Self::NativeWeb),
            "native-desktop" => Ok(Self::NativeDesktop),
            "cli-tool" => Ok(Self::CliTool),
            "desktop-app" => Ok(Self::DesktopApp),
            other => Err(ForgeError::tooling(
                740,
                format!("unknown template: {other}"),
            )
            .with_context(
                "available templates: managed-console, native-service, native-web, native-desktop, cli-tool, desktop-app",
            )),
        }
    }

    /// Returns the canonical kebab-case template name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManagedConsole => "managed-console",
            Self::NativeService => "native-service",
            Self::NativeWeb => "native-web",
            Self::NativeDesktop => "native-desktop",
            Self::CliTool => "cli-tool",
            Self::DesktopApp => "desktop-app",
        }
    }

    /// Returns the primary [`ExecutionPlane`] targeted by this template.
    pub const fn execution_plane(self) -> ExecutionPlane {
        match self {
            Self::ManagedConsole => ExecutionPlane::ForgeClr,
            Self::NativeService
            | Self::NativeWeb
            | Self::NativeDesktop
            | Self::CliTool
            | Self::DesktopApp => ExecutionPlane::RustNative,
        }
    }

    /// Returns a concise human-readable description of the template.
    pub const fn description(self) -> &'static str {
        match self {
            Self::ManagedConsole => {
                "Minimal .NET 10.0 C# console project (classes, interfaces, List<T>, try/finally) runnable on ForgeCLR"
            }
            Self::NativeService => {
                "Rust-native supervised service using OptionsMonitor, SupervisedHost/RestartPolicy, and redacted JSON logging"
            }
            Self::NativeWeb => {
                "Rust-native HTTP web service with ObservabilityMiddleware (/metrics), RequestIdMiddleware, CompressionMiddleware (gzip), /health/live, /health/ready, and CorsPolicy"
            }
            Self::NativeDesktop => {
                "Windows 11 Direct2D/DirectWrite Fluent 2 desktop app using forge-ui-core, forge-ui-fluent, and forge-ui-d2d"
            }
            Self::CliTool => {
                "Rust-native command-line tool built on forge-foundation with structured ForgeError diagnostics, --json output, and forge.toml"
            }
            Self::DesktopApp => {
                "Windows 11 Direct2D/DirectWrite Fluent 2 desktop app with forge.toml manifest, DPI-aware config, and Light/Dark theme hooks (ADR-004)"
            }
        }
    }

    /// Returns `true` when the template generates a Rust crate depending on local FORGE crates.
    pub const fn requires_forge_root(self) -> bool {
        !matches!(self, Self::ManagedConsole)
    }
}

/// Serializable metadata describing one available project template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateDescriptor {
    /// Canonical template identifier.
    pub id: String,
    /// Target execution plane (`forge_clr` or `rust_native`).
    pub execution_plane: ExecutionPlane,
    /// Primary programming language (`"csharp"` or `"rust"`).
    pub language: String,
    /// Short description of the scaffolded project.
    pub description: String,
}

/// Structured output of `forge new --list --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateListReport {
    /// Available project templates.
    pub templates: Vec<TemplateDescriptor>,
}

/// Single planned or written file entry inside [`ScaffoldReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedFile {
    /// Relative path inside the target project directory.
    pub path: String,
    /// Exact UTF-8 byte length of the generated file contents.
    pub bytes: usize,
}

/// Structured output of `forge new <template> <output-dir> [--dry-run] --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaffoldReport {
    /// Template identifier that was scaffolded.
    pub template: String,
    /// Target execution plane.
    pub execution_plane: ExecutionPlane,
    /// Normalized project/package name used in generated manifests and source files.
    pub project_name: String,
    /// Target directory where files were (or would be) created.
    pub output_dir: String,
    /// Whether `--dry-run` prevented writing any files to disk.
    pub dry_run: bool,
    /// Resolved FORGE workspace root used for local Rust path dependencies, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forge_root: Option<String>,
    /// Relative paths of files written inside `output_dir` (empty when `dry_run == true`).
    pub created_files: Vec<String>,
    /// All planned files with their exact UTF-8 byte lengths.
    pub planned_files: Vec<PlannedFile>,
    /// Sum of UTF-8 byte lengths across all planned files.
    pub total_bytes: usize,
}

/// Returns the structured list of all built-in templates.
pub fn list_templates() -> TemplateListReport {
    let templates = TemplateKind::all()
        .into_iter()
        .map(|kind| TemplateDescriptor {
            id: kind.as_str().to_owned(),
            execution_plane: kind.execution_plane(),
            language: match kind {
                TemplateKind::ManagedConsole => String::from("csharp"),
                TemplateKind::NativeService
                | TemplateKind::NativeWeb
                | TemplateKind::NativeDesktop
                | TemplateKind::CliTool
                | TemplateKind::DesktopApp => String::from("rust"),
            },
            description: kind.description().to_owned(),
        })
        .collect();
    TemplateListReport { templates }
}

/// Formats a [`TemplateListReport`] for human-readable terminal output.
pub fn format_template_list_text(report: &TemplateListReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Project Templates ===");
    for item in &report.templates {
        let _ = writeln!(
            out,
            "  {:<18} [{} / {}] {}",
            item.id,
            item.language,
            item.execution_plane.as_str(),
            item.description
        );
    }
    out
}

/// Formats a [`ScaffoldReport`] for human-readable terminal output.
pub fn format_scaffold_text(report: &ScaffoldReport) -> String {
    let mut out = String::new();
    if report.dry_run {
        let _ = writeln!(
            out,
            "Dry-run: would create `{}` project `{}` in {} ({} bytes total)",
            report.template, report.project_name, report.output_dir, report.total_bytes
        );
    } else {
        let _ = writeln!(
            out,
            "Created `{}` project `{}` in {}",
            report.template, report.project_name, report.output_dir
        );
    }
    if let Some(root) = &report.forge_root {
        let _ = writeln!(out, "FORGE workspace root: {root}");
    }
    let _ = writeln!(
        out,
        "{}",
        if report.dry_run {
            "Planned files:"
        } else {
            "Files:"
        }
    );
    for file in &report.planned_files {
        let _ = writeln!(out, "  - {} ({} bytes)", file.path, file.bytes);
    }
    out
}

/// Scaffolds a project from the template specified in `options`.
///
/// Refuses to overwrite a non-empty existing directory unless `options.force` is `true`,
/// and enforces strict path-traversal and Windows reserved device-name validation on both
/// target paths and project names. When `options.dry_run` is `true`, validates everything
/// and reports planned files and byte counts without touching the filesystem.
///
/// # Errors
///
/// Returns a structured [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if the
/// template is unknown, the project name or output directory is invalid, the target directory
/// is non-empty without `--force`, the FORGE workspace root cannot be resolved for a native
/// template, or filesystem I/O fails.
pub fn scaffold_project(options: &NewCreateOptions) -> Result<ScaffoldReport> {
    let kind = TemplateKind::parse(&options.template)?;
    validate_target_path_safety(&options.output_dir)?;
    let raw_name = derive_raw_name(options.name.as_deref(), &options.output_dir)?;
    let validated_raw_name = validate_project_name(&raw_name)?;

    if !options.dry_run {
        validate_target_dir(&options.output_dir, options.force)?;
    }

    let (project_name, resolved_root, files) = match kind {
        TemplateKind::ManagedConsole => {
            let cs_name = sanitize_csharp_name(&validated_raw_name)?;
            let generated = generate_managed_console(&cs_name);
            (cs_name, None, generated)
        }
        TemplateKind::NativeService => {
            let pkg_name = sanitize_rust_package_name(&validated_raw_name)?;
            let root = resolve_forge_root(options.forge_root.as_deref())?;
            let root_str = normalize_toml_path(&root);
            let generated = generate_native_service(&pkg_name, &root_str);
            (pkg_name, Some(root_str), generated)
        }
        TemplateKind::NativeWeb => {
            let pkg_name = sanitize_rust_package_name(&validated_raw_name)?;
            let root = resolve_forge_root(options.forge_root.as_deref())?;
            let root_str = normalize_toml_path(&root);
            let generated = generate_native_web(&pkg_name, &root_str);
            (pkg_name, Some(root_str), generated)
        }
        TemplateKind::NativeDesktop => {
            let pkg_name = sanitize_rust_package_name(&validated_raw_name)?;
            let root = resolve_forge_root(options.forge_root.as_deref())?;
            let root_str = normalize_toml_path(&root);
            let generated = generate_native_desktop(&pkg_name, &root_str);
            (pkg_name, Some(root_str), generated)
        }
        TemplateKind::CliTool => {
            let pkg_name = sanitize_rust_package_name(&validated_raw_name)?;
            let root = resolve_forge_root(options.forge_root.as_deref())?;
            let root_str = normalize_toml_path(&root);
            let generated = generate_cli_tool(&pkg_name, &root_str)?;
            (pkg_name, Some(root_str), generated)
        }
        TemplateKind::DesktopApp => {
            let pkg_name = sanitize_rust_package_name(&validated_raw_name)?;
            let root = resolve_forge_root(options.forge_root.as_deref())?;
            let root_str = normalize_toml_path(&root);
            let generated = generate_desktop_app(&pkg_name, &root_str)?;
            (pkg_name, Some(root_str), generated)
        }
    };

    let planned_files: Vec<PlannedFile> = files
        .iter()
        .map(|(rel_path, content)| PlannedFile {
            path: rel_path.clone(),
            bytes: content.len(),
        })
        .collect();
    let total_bytes: usize = planned_files.iter().map(|f| f.bytes).sum();

    let mut created_files = Vec::new();
    if !options.dry_run {
        fs::create_dir_all(&options.output_dir).map_err(|err| {
            ForgeError::tooling(741, "failed to create target project directory")
                .with_context(options.output_dir.display().to_string())
                .with_source(err)
        })?;

        for (rel_path, content) in files {
            let full_path = options.output_dir.join(&rel_path);
            if let Some(parent) = full_path.parent() {
                fs::create_dir_all(parent).map_err(|err| {
                    ForgeError::tooling(742, "failed to create parent directory for template file")
                        .with_context(parent.display().to_string())
                        .with_source(err)
                })?;
            }
            fs::write(&full_path, content).map_err(|err| {
                ForgeError::tooling(743, "failed to write generated template file")
                    .with_context(full_path.display().to_string())
                    .with_source(err)
            })?;
            created_files.push(rel_path);
        }
    }

    Ok(ScaffoldReport {
        template: kind.as_str().to_owned(),
        execution_plane: kind.execution_plane(),
        project_name,
        output_dir: options.output_dir.display().to_string(),
        dry_run: options.dry_run,
        forge_root: resolved_root,
        created_files,
        planned_files,
        total_bytes,
    })
}

fn validate_target_dir(dir: &Path, force: bool) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    if !dir.is_dir() {
        return Err(ForgeError::tooling(
            744,
            "target output path already exists and is not a directory",
        )
        .with_context(dir.display().to_string()));
    }
    let mut entries = fs::read_dir(dir).map_err(|err| {
        ForgeError::tooling(745, "failed to inspect existing target directory")
            .with_context(dir.display().to_string())
            .with_source(err)
    })?;
    let has_entries = entries.next().transpose().map_err(|err| {
        ForgeError::tooling(746, "failed to read target directory entries")
            .with_context(dir.display().to_string())
            .with_source(err)
    })?;

    if has_entries.is_some() && !force {
        return Err(ForgeError::tooling(
            747,
            "target directory is not empty; pass --force to overwrite",
        )
        .with_context(dir.display().to_string()));
    }
    Ok(())
}

fn derive_raw_name(explicit_name: Option<&str>, output_dir: &Path) -> Result<String> {
    if let Some(name) = explicit_name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(ForgeError::tooling(
                748,
                "project name supplied via --name must not be empty",
            ));
        }
        return Ok(trimmed.to_owned());
    }

    let derived = output_dir
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "." && *s != "..");

    derived.map(ToOwned::to_owned).ok_or_else(|| {
        ForgeError::tooling(
            749,
            "could not infer project name from output directory; pass --name <name>",
        )
        .with_context(output_dir.display().to_string())
    })
}

/// Sanitizes an arbitrary user string into a valid C# identifier / assembly name.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `raw` contains no ASCII alphanumeric or underscore characters.
pub fn sanitize_csharp_name(raw: &str) -> Result<String> {
    let mut out = String::new();
    let mut capitalize_next = true;

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if capitalize_next {
                out.push(ch.to_ascii_uppercase());
                capitalize_next = false;
            } else {
                out.push(ch);
            }
        } else if ch == '_' {
            out.push('_');
            capitalize_next = true;
        } else {
            capitalize_next = true;
        }
    }

    if out.is_empty() {
        return Err(ForgeError::tooling(
            750,
            format!("project name `{raw}` does not contain valid identifier characters"),
        ));
    }

    if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert(0, '_');
    }

    Ok(out)
}

/// Sanitizes an arbitrary user string into a valid Cargo package name (`[a-z][a-z0-9_-]*`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if `raw` contains no ASCII alphanumeric characters.
pub fn sanitize_rust_package_name(raw: &str) -> Result<String> {
    let mut out = String::new();
    let mut last_sep = false;

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_sep = false;
        } else if (ch == '-' || ch == '_' || ch == ' ') && !out.is_empty() && !last_sep {
            out.push('-');
            last_sep = true;
        }
    }

    while out.ends_with('-') {
        out.pop();
    }

    if out.is_empty() {
        return Err(ForgeError::tooling(
            751,
            format!("package name `{raw}` does not contain valid Cargo identifier characters"),
        ));
    }

    if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert_str(0, "app-");
    }

    Ok(out)
}

fn resolve_forge_root(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(root) = explicit {
        let canonical = fs::canonicalize(root).map_err(|err| {
            ForgeError::tooling(752, "failed to resolve --forge-root path")
                .with_context(root.display().to_string())
                .with_source(err)
        })?;
        if !looks_like_forge_workspace(&canonical) {
            return Err(ForgeError::tooling(
                753,
                "specified --forge-root does not contain expected FORGE workspace crates",
            )
            .with_context(canonical.display().to_string()));
        }
        return Ok(canonical);
    }

    if let Ok(cwd) = std::env::current_dir()
        && let Some(found) = find_forge_root_upwards(&cwd)
    {
        return Ok(found);
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(found) = find_forge_root_upwards(&exe)
    {
        return Ok(found);
    }

    Err(ForgeError::tooling(
        754,
        "could not locate FORGE workspace root automatically; pass --forge-root <path>",
    ))
}

fn find_forge_root_upwards(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    while let Some(dir) = current {
        if looks_like_forge_workspace(dir) {
            return fs::canonicalize(dir)
                .ok()
                .or_else(|| Some(dir.to_path_buf()));
        }
        current = dir.parent();
    }
    None
}

fn looks_like_forge_workspace(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file()
        && dir
            .join("crates")
            .join("forge-foundation")
            .join("Cargo.toml")
            .is_file()
}

fn normalize_toml_path(path: &Path) -> String {
    let raw = path.display().to_string();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped.replace('\\', "/")
}

const WORKSPACE_LINTS_TOML: &str = r#"[lints.rust]
missing_docs = "deny"
unsafe_code = "deny"
rust_2018_idioms = { level = "warn", priority = -1 }
unreachable_pub = "warn"
unused_qualifications = "warn"

[lints.clippy]
all = { level = "warn", priority = -1 }
pedantic = { level = "warn", priority = -1 }
dbg_macro = "deny"
todo = "warn"
unimplemented = "warn"
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
module_name_repetitions = "allow"
must_use_candidate = "allow"
"#;

fn generate_managed_console(project_name: &str) -> Vec<(String, String)> {
    let csproj = format!(
        r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>{project_name}</AssemblyName>
    <Version>1.0.0.0</Version>
    <AssemblyVersion>1.0.0.0</AssemblyVersion>
  </PropertyGroup>
</Project>
"#
    );

    let program_cs = format!(
        r#"using System;
using System.Collections.Generic;

namespace {project_name}
{{
    public interface IWorkItem
    {{
        string Describe();
        int Score();
    }}

    public class WorkItem : IWorkItem
    {{
        public string Label;
        public int Points;

        public WorkItem(string label, int points)
        {{
            Label = label;
            Points = points;
        }}

        public string Describe()
        {{
            int pts = Points;
            return Label + ":" + pts.ToString();
        }}

        public int Score()
        {{
            return Points;
        }}
    }}

    public static class Program
    {{
        public static int Summarize(IWorkItem item)
        {{
            Console.WriteLine(item.Describe());
            return item.Score();
        }}

        public static int Main(string[] args)
        {{
            Console.WriteLine("Hello from {project_name} on ForgeCLR!");

            List<WorkItem> items = new List<WorkItem>();
            items.Add(new WorkItem("pe-loader", 10));
            items.Add(new WorkItem("cil-interp", 20));
            items.Add(new WorkItem("mark-sweep-gc", 12));

            int total = 0;
            bool cleanedUp = false;
            try
            {{
                for (int i = 0; i < items.Count; i++)
                {{
                    total = total + Summarize(items[i]);
                }}
            }}
            finally
            {{
                cleanedUp = true;
                Console.WriteLine("Finally: cleanup complete");
            }}

            Console.Write("TotalScore=");
            Console.WriteLine(total);

            if (total == 42 && cleanedUp && items.Count == 3)
            {{
                Console.WriteLine("Status: OK");
                return 0;
            }}

            Console.WriteLine("Status: MISMATCH");
            return 1;
        }}
    }}
}}
"#
    );

    vec![
        (format!("{project_name}.csproj"), csproj),
        (String::from("Program.cs"), program_cs),
    ]
}

const NATIVE_SERVICE_MAIN_TEMPLATE: &str = r##"//! Rust-native FORGE supervised service scaffolded via `forge new native-service`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use forge_config::{ERR_OPTIONS_VALIDATION, OptionsMonitor, REDACTED_VALUE};
use forge_di::ServiceProvider;
use forge_foundation::{ForgeError, Result};
use forge_hosting::{
    BackgroundService, BoxFuture, RestartPolicy, ServiceContext, SupervisedHostBuilder,
    ctrl_c_trigger,
};
use forge_logging::{
    CapturedLog, LogConfig, LogCorrelation, LogFormat, LogLevel, format_json_log_line,
};
use serde::Deserialize;

const DEFAULT_CONFIG_JSON: &str = r#"{
    "service": {
        "name": "__PKG_NAME__",
        "environment": "development",
        "tick_interval_ms": 500
    },
    "auth": {
        "api_key": "local_dev_placeholder_secret"
    }
}"#;

#[derive(Debug, Clone, Deserialize)]
struct ServiceSettings {
    name: String,
    environment: String,
    tick_interval_ms: u64,
}

fn validate_service_settings(settings: &ServiceSettings) -> Result<()> {
    if settings.name.trim().is_empty() {
        return Err(ForgeError::new(
            ERR_OPTIONS_VALIDATION,
            "service.name must not be empty",
        ));
    }
    if settings.tick_interval_ms < 50 {
        return Err(ForgeError::new(
            ERR_OPTIONS_VALIDATION,
            "service.tick_interval_ms must be at least 50ms",
        ));
    }
    Ok(())
}

struct HeartbeatCounter {
    ticks: AtomicU64,
}

impl HeartbeatCounter {
    const fn new() -> Self {
        Self {
            ticks: AtomicU64::new(0),
        }
    }

    fn increment(&self) -> u64 {
        self.ticks.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn total(&self) -> u64 {
        self.ticks.load(Ordering::SeqCst)
    }
}

struct HeartbeatWorker {
    options: Arc<OptionsMonitor<ServiceSettings>>,
    counter: Arc<HeartbeatCounter>,
}

impl BackgroundService for HeartbeatWorker {
    fn name(&self) -> &'static str {
        "heartbeat-worker"
    }

    fn run(&self, ctx: ServiceContext) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            loop {
                let settings = self.options.current();
                let interval = Duration::from_millis(settings.tick_interval_ms);
                tokio::select! {
                    () = ctx.shutdown_token().cancelled() => {
                        tracing::info!(
                            service = %settings.name,
                            ticks = self.counter.total(),
                            "heartbeat worker stopped"
                        );
                        return Ok(());
                    }
                    () = tokio::time::sleep(interval) => {
                        let tick = self.counter.increment();
                        tracing::info!(
                            service = %settings.name,
                            environment = %settings.environment,
                            generation = self.options.generation(),
                            tick,
                            "heartbeat tick processed"
                        );
                    }
                }
            }
        })
    }
}

fn resolve_options_monitor(sp: &ServiceProvider) -> Result<Arc<OptionsMonitor<ServiceSettings>>> {
    sp.resolve::<OptionsMonitor<ServiceSettings>>()
}

async fn run_service() -> Result<()> {
    let mut host = SupervisedHostBuilder::new()
        .configure(|cfg| {
            cfg.add_json_str(DEFAULT_CONFIG_JSON)
                .add_env_prefix("FORGE_")
        })
        .configure_logging(
            LogConfig::new()
                .with_level(LogLevel::Info)
                .with_format(LogFormat::Compact),
        )
        .try_configure_services(|services, cfg| {
            let monitor = OptionsMonitor::<ServiceSettings>::from_config_section(
                cfg,
                "service",
                validate_service_settings,
            )?;
            services.add_singleton_instance(Arc::new(monitor));
            services.add_singleton_instance(Arc::new(HeartbeatCounter::new()));
            Ok(())
        })
        .add_worker(
            RestartPolicy::OnFailure {
                max_restarts: 3,
                backoff_ms: 250,
            },
            |sp| {
                let options = resolve_options_monitor(sp)?;
                let counter = sp.resolve::<HeartbeatCounter>()?;
                Ok(HeartbeatWorker { options, counter })
            },
        )
        .with_shutdown_timeout(Duration::from_secs(3))
        .build()?;

    let monitor = resolve_options_monitor(host.services())?;
    let _reload_subscription = monitor.on_change(|updated, generation| {
        tracing::info!(
            service = %updated.name,
            tick_interval_ms = updated.tick_interval_ms,
            generation,
            "live options snapshot reloaded"
        );
    });

    let settings = monitor.current();
    let redacted_key = host
        .config()
        .redacted_summary()
        .get("auth:api_key")
        .cloned()
        .unwrap_or_else(|| String::from(REDACTED_VALUE));

    let mut startup_fields = BTreeMap::new();
    startup_fields.insert(String::from("environment"), settings.environment.clone());
    startup_fields.insert(String::from("api_key"), redacted_key);
    let startup_log = CapturedLog {
        level: LogLevel::Info,
        target: String::from("__PKG_NAME__"),
        message: String::from("starting supervised native service (press Ctrl+C to stop)"),
        fields: startup_fields,
    };
    let correlation = LogCorrelation::new().with_service(settings.name.clone());
    let structured_line = format_json_log_line(&startup_log, &correlation);
    tracing::info!(json_log = %structured_line, "service startup envelope ready");

    let report = host.run_until_shutdown(ctrl_c_trigger()).await?;
    tracing::info!(
        startup_order = ?report.startup_order(),
        shutdown_order = ?report.shutdown_order(),
        clean = report.completed_cleanly(),
        "supervised native service exited"
    );
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run_service().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("__PKG_NAME__ error: {err}");
            ExitCode::FAILURE
        }
    }
}
"##;

fn generate_native_service(pkg_name: &str, forge_root: &str) -> Vec<(String, String)> {
    let cargo_toml = format!(
        r#"[workspace]

[package]
name = "{pkg_name}"
version = "0.1.0"
edition = "2024"
rust-version = "1.100.0"
publish = false

[dependencies]
forge-config = {{ path = "{forge_root}/crates/forge-config" }}
forge-di = {{ path = "{forge_root}/frameworks/forge-di" }}
forge-foundation = {{ path = "{forge_root}/crates/forge-foundation" }}
forge-hosting = {{ path = "{forge_root}/frameworks/forge-hosting" }}
forge-logging = {{ path = "{forge_root}/crates/forge-logging" }}
serde = {{ version = "1.0", features = ["derive"] }}
tokio = {{ version = "1", features = ["rt-multi-thread", "macros", "net", "sync", "time", "signal"] }}
tracing = "0.1"

{WORKSPACE_LINTS_TOML}"#
    );

    let main_rs = NATIVE_SERVICE_MAIN_TEMPLATE.replace("__PKG_NAME__", pkg_name);

    vec![
        (String::from("Cargo.toml"), cargo_toml),
        (String::from("src/main.rs"), main_rs),
    ]
}

const NATIVE_WEB_MAIN_TEMPLATE: &str = r#"//! Rust-native FORGE HTTP web service scaffolded via `forge new native-web`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_di::ServiceProvider;
use forge_foundation::Result;
use forge_hosting::ctrl_c_trigger;
use forge_http::{CorsPolicy, HttpResponse, Method, REQUEST_ID_HEADER, StatusCode};
use forge_logging::{LogConfig, LogFormat, LogLevel};
use forge_telemetry::TelemetryConfig;
use forge_web::{
    CompressionConfig, CompressionMiddleware, DEFAULT_METRICS_PATH, HEALTH_LIVE_PATH,
    HEALTH_READY_PATH, HealthCheck, HealthCheckFuture, HealthCheckResult, HealthRegistry,
    ObservabilityConfig, ObservabilityMiddleware, ObservabilityState, RequestContext,
    RequestIdConfig, RequestIdMiddleware, WebAppBuilder,
};
use serde::Serialize;

struct AppState {
    service_name: String,
    requests: AtomicU64,
}

impl AppState {
    fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
            requests: AtomicU64::new(0),
        }
    }

    fn next_request(&self) -> u64 {
        self.requests.fetch_add(1, Ordering::SeqCst) + 1
    }
}

struct ServiceReadinessCheck;

impl HealthCheck for ServiceReadinessCheck {
    fn name(&self) -> &'static str {
        "service"
    }

    fn check(&self) -> HealthCheckFuture<'_> {
        Box::pin(async { HealthCheckResult::healthy("service").with_detail("ready") })
    }
}

#[derive(Debug, Serialize)]
struct InfoPayload {
    service: String,
    request_number: u64,
    request_id: String,
}

async fn handle_info(ctx: RequestContext) -> Result<HttpResponse> {
    let state = ctx.services().resolve::<AppState>()?;
    let payload = InfoPayload {
        service: state.service_name.clone(),
        request_number: state.next_request(),
        request_id: ctx.request_id().to_owned(),
    };
    HttpResponse::json(StatusCode::OK, &payload)
}

fn resolve_telemetry_name(sp: &ServiceProvider) -> Result<String> {
    let cfg = sp.resolve::<TelemetryConfig>()?;
    Ok(cfg.service_name.clone())
}

async fn run_server() -> Result<()> {
    let telemetry_cfg = TelemetryConfig::new("__PKG_NAME__")
        .with_service_version("0.1.0")
        .with_environment("development");
    telemetry_cfg.validate()?;

    let observability_state = ObservabilityState::with_config(
        ObservabilityConfig::new().with_metrics_path(DEFAULT_METRICS_PATH),
    )?;
    let observability_middleware = ObservabilityMiddleware::new(observability_state);

    let request_id_middleware = RequestIdMiddleware::new(
        RequestIdConfig::new()
            .with_header_name(REQUEST_ID_HEADER)
            .with_prefix("req-"),
    );

    let compression_middleware = CompressionMiddleware::new(
        CompressionConfig::new()
            .with_gzip(true)
            .with_deflate(true),
    );

    let health_registry =
        HealthRegistry::new("__PKG_NAME__").with_readiness_check(ServiceReadinessCheck);

    let cors_policy = CorsPolicy::builder()
        .allow_origin("http://localhost:3000")
        .allow_methods([Method::GET, Method::POST])
        .allow_headers(["content-type", REQUEST_ID_HEADER])
        .expose_header(REQUEST_ID_HEADER)
        .max_age_secs(300)
        .build()?;

    let app = WebAppBuilder::new()
        .configure_logging(
            LogConfig::new()
                .with_level(LogLevel::Info)
                .with_format(LogFormat::Compact),
        )
        .try_configure_services(move |services, _cfg| {
            services.add_singleton_instance(Arc::new(AppState::new("__PKG_NAME__")));
            services.add_singleton_instance(Arc::new(telemetry_cfg.clone()));
            Ok(())
        })
        .with_observability_middleware(observability_middleware)
        .mount_metrics_endpoint(DEFAULT_METRICS_PATH)
        .with_request_id_middleware(request_id_middleware)
        .with_compression_middleware(compression_middleware)
        .with_health_registry(health_registry)
        .add_health_probes()
        .with_cors(cors_policy)
        .get("/api/info", handle_info)
        .build()?;

    let service_name = resolve_telemetry_name(app.services())?;
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let running = app.bind(bind_addr).await?;

    tracing::info!(
        service = %service_name,
        addr = %running.addr(),
        metrics_endpoint = DEFAULT_METRICS_PATH,
        live_probe = HEALTH_LIVE_PATH,
        ready_probe = HEALTH_READY_PATH,
        "listening on ephemeral loopback address (GET /metrics, GET /health/live, GET /health/ready, GET /api/info); press Ctrl+C to stop"
    );

    ctrl_c_trigger().await;
    running.shutdown().await
}

#[tokio::main]
async fn main() -> ExitCode {
    match run_server().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("__PKG_NAME__ error: {err}");
            ExitCode::FAILURE
        }
    }
}
"#;

fn generate_native_web(pkg_name: &str, forge_root: &str) -> Vec<(String, String)> {
    let cargo_toml = format!(
        r#"[workspace]

[package]
name = "{pkg_name}"
version = "0.1.0"
edition = "2024"
rust-version = "1.100.0"
publish = false

[dependencies]
forge-di = {{ path = "{forge_root}/frameworks/forge-di" }}
forge-foundation = {{ path = "{forge_root}/crates/forge-foundation" }}
forge-hosting = {{ path = "{forge_root}/frameworks/forge-hosting" }}
forge-http = {{ path = "{forge_root}/frameworks/forge-http" }}
forge-logging = {{ path = "{forge_root}/crates/forge-logging" }}
forge-telemetry = {{ path = "{forge_root}/crates/forge-telemetry" }}
forge-web = {{ path = "{forge_root}/frameworks/forge-web" }}
serde = {{ version = "1.0", features = ["derive"] }}
serde_json = "1.0"
tokio = {{ version = "1", features = ["rt-multi-thread", "macros", "net", "sync", "time", "signal"] }}
tracing = "0.1"

{WORKSPACE_LINTS_TOML}"#
    );

    let main_rs = NATIVE_WEB_MAIN_TEMPLATE.replace("__PKG_NAME__", pkg_name);

    vec![
        (String::from("Cargo.toml"), cargo_toml),
        (String::from("src/main.rs"), main_rs),
    ]
}

fn generate_native_desktop(pkg_name: &str, forge_root: &str) -> Vec<(String, String)> {
    let cargo_toml = format!(
        r#"[workspace]

[package]
name = "{pkg_name}"
version = "0.1.0"
edition = "2024"
rust-version = "1.100.0"
publish = false

[dependencies]
forge-foundation = {{ path = "{forge_root}/crates/forge-foundation" }}
forge-ui-core = {{ path = "{forge_root}/desktop/forge-ui-core" }}
forge-ui-d2d = {{ path = "{forge_root}/desktop/forge-ui-d2d" }}
forge-ui-fluent = {{ path = "{forge_root}/desktop/forge-ui-fluent" }}

{WORKSPACE_LINTS_TOML}"#
    );

    let main_rs = format!(
        r#"//! Windows 11 Direct2D/DirectWrite Fluent 2 desktop application (ADR-004)
//! scaffolded via `forge new native-desktop`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::process::ExitCode;

use forge_foundation::Result;
use forge_ui_core::{{CrossAlign, Edges, Length}};
use forge_ui_d2d::{{AppContext, FluentApp, FluentWindow, FluentWindowConfig, ViewContext}};
use forge_ui_fluent::{{BadgeTone, ButtonVariant, FluentSpacing, TextStyle, TextTone, Widget}};

const ACTION_INCREMENT: &str = "increment";
const ACTION_TOGGLE_THEME: &str = "toggle_theme";

#[derive(Debug, Default)]
struct DesktopApp {{
    counter: u32,
}}

impl FluentApp for DesktopApp {{
    fn view(&self, ctx: &ViewContext<'_>) -> Widget {{
        let header = Widget::row(vec![
            Widget::column(vec![
                Widget::text("{pkg_name}", TextStyle::Title),
                Widget::text(
                    "FORGE Direct2D / DirectWrite Fluent 2 Desktop Application (ADR-004)",
                    TextStyle::Body,
                )
                .tone(TextTone::Secondary),
            ])
            .gap(FluentSpacing::XS)
            .width(Length::Auto),
            Widget::spacer(),
            Widget::badge(
                format!("Theme: {{}}", ctx.theme.mode.as_str()),
                BadgeTone::Accent,
            ),
        ])
        .cross_align(CrossAlign::Center);

        let card = Widget::card(vec![
            Widget::text("Interactive Counter", TextStyle::Subtitle),
            Widget::text(
                format!("Button clicks: {{}}", self.counter),
                TextStyle::BodyStrong,
            ),
            Widget::row(vec![
                Widget::button("Increment (+1)", ButtonVariant::Accent).key(ACTION_INCREMENT),
                Widget::button("Toggle Light / Dark", ButtonVariant::Standard)
                    .key(ACTION_TOGGLE_THEME),
            ])
            .gap(FluentSpacing::SM),
        ])
        .gap(FluentSpacing::MD);

        Widget::column(vec![header, Widget::divider(), card])
            .padding(Edges::all(FluentSpacing::XL))
            .gap(FluentSpacing::LG)
    }}

    fn on_action(&mut self, action: &str, ctx: &mut AppContext) {{
        match action {{
            ACTION_INCREMENT => {{
                self.counter = self.counter.saturating_add(1);
            }}
            ACTION_TOGGLE_THEME => {{
                ctx.toggle_theme();
            }}
            _ => {{}}
        }}
    }}
}}

fn run_app() -> Result<()> {{
    let config = FluentWindowConfig::new("{pkg_name} — FORGE Fluent 2").size(820, 520);
    let mut window = FluentWindow::new(config, DesktopApp::default())?;
    window.run()
}}

fn main() -> ExitCode {{
    match run_app() {{
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {{
            eprintln!("{pkg_name} error: {{err}}");
            ExitCode::FAILURE
        }}
    }}
}}
"#
    );

    vec![
        (String::from("Cargo.toml"), cargo_toml),
        (String::from("src/main.rs"), main_rs),
    ]
}

fn generate_cli_tool(pkg_name: &str, forge_root: &str) -> Result<Vec<(String, String)>> {
    let cargo_toml = format!(
        r#"[workspace]

[package]
name = "{pkg_name}"
version = "0.1.0"
edition = "2024"
rust-version = "1.100.0"
publish = false

[dependencies]
forge-foundation = {{ path = "{forge_root}/crates/forge-foundation" }}
serde = {{ version = "1.0", features = ["derive"] }}
serde_json = "1.0"

{WORKSPACE_LINTS_TOML}"#
    );

    let main_rs = format!(
        r#"//! Rust-native FORGE CLI tool scaffolded via `forge new cli-tool`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::env;
use std::process::ExitCode;

use forge_foundation::{{ForgeError, Result, WorkspaceInfo}};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct StatusPayload {{
    tool: &'static str,
    version: &'static str,
    target: String,
    ok: bool,
}}

fn run_cli<I>(args: I) -> Result<String>
where
    I: IntoIterator<Item = String>,
{{
    let mut json = false;
    for arg in args {{
        match arg.as_str() {{
            "-h" | "--help" => {{
                return Ok(String::from(
                    "Usage: {pkg_name} [--json] [--help] [--version]\n",
                ));
            }}
            "-V" | "--version" => {{
                return Ok(String::from("{pkg_name} 0.1.0\n"));
            }}
            "--json" => json = true,
            other => {{
                return Err(ForgeError::tooling(
                    901,
                    format!("unrecognized argument: {{other}}"),
                ));
            }}
        }}
    }}

    let info = WorkspaceInfo::current();
    let payload = StatusPayload {{
        tool: "{pkg_name}",
        version: "0.1.0",
        target: info.primary_target().to_string(),
        ok: true,
    }};

    if json {{
        let mut rendered = serde_json::to_string_pretty(&payload).map_err(|err| {{
            ForgeError::tooling(902, "failed to serialize JSON output").with_source(err)
        }})?;
        rendered.push('\n');
        Ok(rendered)
    }} else {{
        Ok(format!(
            "{{}} v{{}} (target={{}}, ok={{}})\n",
            payload.tool, payload.version, payload.target, payload.ok
        ))
    }}
}}

fn main() -> ExitCode {{
    match run_cli(env::args().skip(1)) {{
        Ok(output) => {{
            print!("{{output}}");
            ExitCode::SUCCESS
        }}
        Err(err) => {{
            eprintln!("error: {{err}}");
            ExitCode::FAILURE
        }}
    }}
}}
"#
    );

    let forge_toml =
        ForgeManifest::new(pkg_name, ManifestProjectKind::CliTool, RuntimeTier::Tier0)?
            .to_toml_string();

    Ok(vec![
        (String::from("Cargo.toml"), cargo_toml),
        (String::from("forge.toml"), forge_toml),
        (String::from("src/main.rs"), main_rs),
    ])
}

fn generate_desktop_app(pkg_name: &str, forge_root: &str) -> Result<Vec<(String, String)>> {
    let mut files = generate_native_desktop(pkg_name, forge_root);
    let forge_toml = ForgeManifest::new(
        pkg_name,
        ManifestProjectKind::DesktopApp,
        RuntimeTier::Tier0,
    )?
    .to_toml_string();
    files.insert(1, (String::from("forge.toml"), forge_toml));
    Ok(files)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "forge_cli_unit_{tag}_{}_{nanos}_{id}",
            std::process::id()
        ))
    }

    #[test]
    fn sanitizes_csharp_and_rust_names() -> Result<()> {
        assert_eq!(sanitize_csharp_name("my-hello_app")?, "MyHello_App");
        assert_eq!(sanitize_csharp_name("123app")?, "_123app");
        assert!(sanitize_csharp_name("---").is_err());

        assert_eq!(
            sanitize_rust_package_name("My Service App")?,
            "my-service-app"
        );
        assert_eq!(sanitize_rust_package_name("123-demo")?, "app-123-demo");
        assert!(sanitize_rust_package_name("!!!").is_err());
        Ok(())
    }

    #[test]
    fn refuses_non_empty_directory_without_force_and_allows_with_force() -> Result<()> {
        let dir = unique_temp_dir("overwrite");
        fs::create_dir_all(&dir).map_err(|err| {
            ForgeError::tooling(759, "failed to create test dir").with_source(err)
        })?;
        fs::write(dir.join("existing.txt"), "keep")
            .map_err(|err| ForgeError::tooling(759, "failed to write sentinel").with_source(err))?;

        let opts = NewCreateOptions {
            template: String::from("managed-console"),
            output_dir: dir.clone(),
            name: Some(String::from("DemoApp")),
            forge_root: None,
            force: false,
            dry_run: false,
            json: false,
        };
        let err = scaffold_project(&opts).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert!(err.message().contains("--force"));
        }

        let force_opts = NewCreateOptions {
            force: true,
            ..opts
        };
        let report = scaffold_project(&force_opts)?;
        assert_eq!(report.project_name, "DemoApp");
        assert!(dir.join("DemoApp.csproj").is_file());
        assert!(dir.join("Program.cs").is_file());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn lists_all_six_templates_and_round_trips_json()
    -> core::result::Result<(), Box<dyn std::error::Error>> {
        let list = list_templates();
        assert_eq!(list.templates.len(), 6);
        assert!(list.templates.iter().any(|t| t.id == "managed-console"));
        assert!(list.templates.iter().any(|t| t.id == "native-service"));
        assert!(list.templates.iter().any(|t| t.id == "native-web"));
        assert!(list.templates.iter().any(|t| t.id == "native-desktop"));
        assert!(list.templates.iter().any(|t| t.id == "cli-tool"));
        assert!(list.templates.iter().any(|t| t.id == "desktop-app"));

        let json = serde_json::to_string_pretty(&list)?;
        let decoded: TemplateListReport = serde_json::from_str(&json)?;
        assert_eq!(decoded, list);
        Ok(())
    }

    #[test]
    fn all_templates_are_free_of_stale_license_claims_and_native_web_wires_probes_and_cors()
    -> Result<()> {
        let all_files = [
            generate_managed_console("DemoConsole"),
            generate_native_service("demo-service", "C:/forge"),
            generate_native_web("demo-web", "C:/forge"),
            generate_native_desktop("demo-desktop", "C:/forge"),
            generate_cli_tool("demo-cli", "C:/forge")?,
            generate_desktop_app("demo-desktop-app", "C:/forge")?,
        ];

        for files in &all_files {
            for (rel_path, content) in files {
                let lower = content.to_ascii_lowercase();
                for forbidden in ["mit", "apache", "open-source", "open source"] {
                    assert!(
                        !lower.contains(forbidden),
                        "template file `{rel_path}` contained stale claim `{forbidden}`"
                    );
                }
            }
        }

        let service_main = &all_files[1][1].1;
        assert!(service_main.contains("OptionsMonitor"));
        assert!(service_main.contains("SupervisedHostBuilder"));
        assert!(service_main.contains("RestartPolicy"));
        assert!(service_main.contains("format_json_log_line"));

        let web_main = &all_files[2][1].1;
        assert!(web_main.contains("ObservabilityMiddleware"));
        assert!(web_main.contains("ObservabilityState"));
        assert!(web_main.contains("DEFAULT_METRICS_PATH"));
        assert!(web_main.contains("mount_metrics_endpoint"));
        assert!(web_main.contains("RequestIdMiddleware"));
        assert!(web_main.contains("CompressionMiddleware"));
        assert!(web_main.contains("with_gzip(true)"));
        assert!(web_main.contains("HealthRegistry"));
        assert!(web_main.contains("add_health_probes"));
        assert!(web_main.contains("HEALTH_LIVE_PATH"));
        assert!(web_main.contains("HEALTH_READY_PATH"));
        assert!(web_main.contains("/metrics"));
        assert!(web_main.contains("/health/live"));
        assert!(web_main.contains("/health/ready"));
        assert!(web_main.contains("CorsPolicy"));
        assert!(web_main.contains("with_cors"));
        Ok(())
    }
}
