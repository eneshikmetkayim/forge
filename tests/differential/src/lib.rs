//! Automated `.NET 10 LTS` vs `ForgeCLR` differential test harness (`VS-007`).
//!
//! `forge-differential` compiles real `net10.0` C# programs using the installed Microsoft
//! `.NET 10 LTS` SDK, executes each compiled `.dll` on:
//!
//! 1. Microsoft's `.NET 10 LTS` runtime (`dotnet <dll>`) as the behavioral oracle;
//! 2. `ForgeCLR` in-process via [`forge_clr::ForgeClrRuntime`]; and
//! 3. `ForgeCLR` out-of-process via the standalone `forge-run` CLI binary —
//!    without loading or hosting Microsoft's `CoreCLR`.
//!
//! Outcomes are captured in serializable [`DifferentialOutcome`] records so compatibility
//! claims in `docs/COMPATIBILITY.md` are backed strictly by reproducible test evidence.
//!
//! # Examples
//!
//! ```
//! use forge_differential::{BuildConfiguration, DifferentialOutcome};
//!
//! let outcome = DifferentialOutcome {
//!     program_name: String::from("Sample"),
//!     configuration: BuildConfiguration::Release.as_str().to_owned(),
//!     dotnet_exit_code: 0,
//!     forge_exit_code: 0,
//!     dotnet_stdout: String::from("ok"),
//!     forge_stdout: String::from("ok"),
//!     matched: true,
//!     forge_instructions_executed: 12,
//!     dotnet_stderr: String::new(),
//!     forge_cli_exit_code: Some(0),
//!     forge_cli_stdout: Some(String::from("ok")),
//!     forge_cli_stderr: Some(String::new()),
//!     cli_matched: Some(true),
//! };
//!
//! assert!(outcome.matched);
//! assert!(serde_json::to_string(&outcome).is_ok());
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::fmt;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_clr::{ExecutionConfig, ExecutionResult, ForgeClrRuntime, ManagedAssembly};
use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

static TEMP_DIR_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static BINARY_CACHE: OnceLock<Mutex<HashMap<String, PathBuf>>> = OnceLock::new();

/// `.NET` build configuration passed to `dotnet build -c <Debug|Release>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BuildConfiguration {
    /// Unoptimized Debug build (`dotnet build -c Debug`).
    Debug,
    /// Optimized Release build (`dotnet build -c Release`).
    Release,
}

impl BuildConfiguration {
    /// Returns both standard `.NET` build configurations (`Debug` and `Release`).
    pub const fn all() -> [Self; 2] {
        [Self::Debug, Self::Release]
    }

    /// Returns the canonical `MSBuild` configuration name (`"Debug"` or `"Release"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "Debug",
            Self::Release => "Release",
        }
    }
}

impl fmt::Display for BuildConfiguration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Captured exit status and standard streams of an external process execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessOutput {
    /// Process exit code (or `-1` if terminated by signal without a numeric code).
    pub exit_code: i32,
    /// Decoded UTF-8 standard output stream.
    pub stdout: String,
    /// Decoded UTF-8 standard error stream.
    pub stderr: String,
}

/// Machine-readable differential comparison outcome between Microsoft `.NET 10 LTS`
/// and `ForgeCLR` for a single compiled C# assembly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferentialOutcome {
    /// Logical program / assembly name under test.
    pub program_name: String,
    /// `.NET` build configuration (`"Debug"` or `"Release"`).
    pub configuration: String,
    /// Process exit code returned by Microsoft `.NET 10 LTS` (`dotnet <dll>`).
    pub dotnet_exit_code: i32,
    /// Managed exit code returned by `ForgeClrRuntime::execute_entry_point`.
    pub forge_exit_code: i32,
    /// Exact standard output captured from Microsoft `.NET 10 LTS`.
    pub dotnet_stdout: String,
    /// Exact standard output captured from in-process `ForgeClrRuntime`.
    pub forge_stdout: String,
    /// `true` iff `.NET 10 LTS` and `ForgeCLR` produced identical exit codes and stdout
    /// (including `forge-run` CLI parity when CLI verification is enabled).
    pub matched: bool,
    /// Total `CIL` instructions executed by `ForgeCLR`.
    pub forge_instructions_executed: u64,
    /// Standard error captured from Microsoft `.NET 10 LTS`.
    pub dotnet_stderr: String,
    /// Process exit code returned by the standalone `forge-run` CLI binary, if executed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forge_cli_exit_code: Option<i32>,
    /// Exact standard output captured from `forge-run`, if executed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forge_cli_stdout: Option<String>,
    /// Standard error captured from `forge-run`, if executed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forge_cli_stderr: Option<String>,
    /// `true` iff the standalone `forge-run` CLI matched `.NET 10 LTS` exit code and stdout
    /// with empty stderr, if executed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_matched: Option<bool>,
}

/// RAII temporary directory guard that deletes its directory tree on drop.
#[derive(Debug)]
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forge_diff_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|err| {
            ForgeError::tooling(
                600,
                "failed to create temporary differential build directory",
            )
            .with_context(dir.display().to_string())
            .with_source(err)
        })?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// A compiled `net10.0` assembly residing inside an isolated temporary directory.
///
/// The temporary directory (including `.dll`, `.runtimeconfig.json`, and build outputs)
/// is cleaned up automatically when [`CompiledAssembly`] is dropped.
#[derive(Debug)]
pub struct CompiledAssembly {
    _temp_dir: TempDirGuard,
    program_name: String,
    configuration: BuildConfiguration,
    dll_path: PathBuf,
}

impl CompiledAssembly {
    /// Returns the logical program / assembly name.
    pub fn program_name(&self) -> &str {
        &self.program_name
    }

    /// Returns the build configuration used to compile this assembly.
    pub const fn configuration(&self) -> BuildConfiguration {
        self.configuration
    }

    /// Returns the filesystem path to the compiled `.dll` assembly.
    pub fn dll_path(&self) -> &Path {
        &self.dll_path
    }
}

/// Reusable `.NET 10 LTS` vs `ForgeCLR` differential test runner.
#[derive(Debug, Clone)]
pub struct DifferentialRunner {
    config: ExecutionConfig,
    verify_cli: bool,
    forge_run_bin: Option<PathBuf>,
}

impl Default for DifferentialRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl DifferentialRunner {
    /// Creates a new [`DifferentialRunner`] with default [`ExecutionConfig`] guardrails
    /// and both in-process `ForgeClrRuntime` and standalone `forge-run` CLI verification enabled.
    pub fn new() -> Self {
        Self {
            config: ExecutionConfig::default(),
            verify_cli: true,
            forge_run_bin: None,
        }
    }

    /// Overrides the [`ExecutionConfig`] passed to `ForgeClrRuntime`.
    #[must_use]
    pub const fn with_config(mut self, config: ExecutionConfig) -> Self {
        self.config = config;
        self
    }

    /// Enables or disables out-of-process `forge-run` CLI verification alongside
    /// in-process `ForgeClrRuntime` execution.
    #[must_use]
    pub const fn with_cli_verification(mut self, verify_cli: bool) -> Self {
        self.verify_cli = verify_cli;
        self
    }

    /// Supplies an explicit path to the `forge-run` CLI executable rather than resolving
    /// it from the Cargo workspace.
    #[must_use]
    pub fn with_forge_run_bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.forge_run_bin = Some(path.into());
        self
    }

    /// Compiles an inline `net10.0` C# source program in an isolated temporary directory
    /// using `dotnet build -c <configuration>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if writing
    /// project files or invoking `dotnet build` fails.
    pub fn compile_csharp_source(
        &self,
        program_name: &str,
        program_cs: &str,
        configuration: BuildConfiguration,
    ) -> Result<CompiledAssembly> {
        let csproj = format!(
            r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>{program_name}</AssemblyName>
  </PropertyGroup>
</Project>
"#
        );

        let temp_dir = TempDirGuard::create(program_name)?;
        let csproj_path = temp_dir.path().join(format!("{program_name}.csproj"));
        let program_path = temp_dir.path().join("Program.cs");
        fs::write(&csproj_path, csproj).map_err(|err| {
            ForgeError::tooling(601, "failed writing temporary .csproj")
                .with_context(csproj_path.display().to_string())
                .with_source(err)
        })?;
        fs::write(&program_path, program_cs).map_err(|err| {
            ForgeError::tooling(602, "failed writing temporary Program.cs")
                .with_context(program_path.display().to_string())
                .with_source(err)
        })?;

        run_dotnet_build(temp_dir, &csproj_path, program_name, configuration)
    }

    /// Copies an existing `.csproj` directory (`.csproj` and `*.cs` files only, leaving the
    /// source tree clean of `bin/` and `obj/`) into an isolated temporary directory and builds
    /// it using `dotnet build -c <configuration>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if reading the
    /// project directory, copying sources, or invoking `dotnet build` fails.
    pub fn compile_csproj_dir(
        &self,
        project_dir: &Path,
        project_name: &str,
        configuration: BuildConfiguration,
    ) -> Result<CompiledAssembly> {
        let temp_dir = TempDirGuard::create(project_name)?;
        let entries = fs::read_dir(project_dir).map_err(|err| {
            ForgeError::tooling(603, "failed reading C# project directory")
                .with_context(project_dir.display().to_string())
                .with_source(err)
        })?;

        let mut csproj_path: Option<PathBuf> = None;
        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                ForgeError::tooling(603, "failed iterating C# project directory")
                    .with_context(project_dir.display().to_string())
                    .with_source(err)
            })?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let ext = path.extension().and_then(|s| s.to_str());
            if matches!(ext, Some("csproj" | "cs")) {
                let Some(file_name) = path.file_name() else {
                    continue;
                };
                let dest = temp_dir.path().join(file_name);
                fs::copy(&path, &dest).map_err(|err| {
                    ForgeError::tooling(604, "failed copying C# project file to temp directory")
                        .with_context(path.display().to_string())
                        .with_source(err)
                })?;
                if ext == Some("csproj") {
                    csproj_path = Some(dest);
                }
            }
        }

        let csproj_path = csproj_path.ok_or_else(|| {
            ForgeError::tooling(605, "no .csproj file found in project directory")
                .with_context(project_dir.display().to_string())
        })?;

        run_dotnet_build(temp_dir, &csproj_path, project_name, configuration)
    }

    /// Executes a compiled `.dll` on Microsoft `.NET 10 LTS` (`dotnet <dll>`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if spawning
    /// `dotnet` fails.
    pub fn run_dotnet(&self, dll_path: &Path) -> Result<ProcessOutput> {
        let output = Command::new("dotnet")
            .env("DOTNET_SYSTEM_GLOBALIZATION_INVARIANT", "1")
            .arg(dll_path)
            .output()
            .map_err(|err| {
                ForgeError::tooling(610, "failed invoking `dotnet` reference runtime")
                    .with_context(dll_path.display().to_string())
                    .with_source(err)
            })?;
        Ok(ProcessOutput {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    /// Executes a compiled `.dll` in-process using [`ForgeClrRuntime`].
    ///
    /// # Errors
    ///
    /// Returns any [`ForgeError`] raised while loading or interpreting the assembly.
    pub fn run_forge_in_process(&self, dll_path: &Path) -> Result<ExecutionResult> {
        let assembly = ManagedAssembly::from_file(dll_path)?;
        let mut runtime = ForgeClrRuntime::with_config(self.config);
        runtime.execute_entry_point(&assembly)
    }

    /// Executes a compiled `.dll` out-of-process using the standalone `forge-run` CLI binary.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if resolving
    /// or spawning `forge-run` fails.
    pub fn run_forge_cli(&self, dll_path: &Path) -> Result<ProcessOutput> {
        let exe = match &self.forge_run_bin {
            Some(path) => path.clone(),
            None => resolve_workspace_binary("forge-run")?,
        };
        let output = Command::new(&exe).arg(dll_path).output().map_err(|err| {
            ForgeError::tooling(611, "failed invoking `forge-run` CLI binary")
                .with_context(format!("exe={}, dll={}", exe.display(), dll_path.display()))
                .with_source(err)
        })?;
        Ok(ProcessOutput {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    /// Runs a differential comparison on an already-compiled [`CompiledAssembly`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if invoking `.NET 10`, in-process `ForgeCLR`, or `forge-run`
    /// fails unexpectedly.
    pub fn compare_compiled(&self, compiled: &CompiledAssembly) -> Result<DifferentialOutcome> {
        let dotnet = self.run_dotnet(compiled.dll_path())?;
        let forge = self.run_forge_in_process(compiled.dll_path())?;

        let in_process_matched =
            dotnet.exit_code == forge.exit_code && dotnet.stdout == forge.stdout;

        let (forge_cli_exit_code, forge_cli_stdout, forge_cli_stderr, cli_matched) =
            if self.verify_cli {
                let cli = self.run_forge_cli(compiled.dll_path())?;
                let matched = dotnet.exit_code == cli.exit_code
                    && dotnet.stdout == cli.stdout
                    && cli.stderr.is_empty();
                (
                    Some(cli.exit_code),
                    Some(cli.stdout),
                    Some(cli.stderr),
                    Some(matched),
                )
            } else {
                (None, None, None, None)
            };

        let matched = in_process_matched && cli_matched.unwrap_or(true);

        Ok(DifferentialOutcome {
            program_name: compiled.program_name().to_owned(),
            configuration: compiled.configuration().as_str().to_owned(),
            dotnet_exit_code: dotnet.exit_code,
            forge_exit_code: forge.exit_code,
            dotnet_stdout: dotnet.stdout,
            forge_stdout: forge.stdout,
            matched,
            forge_instructions_executed: forge.instructions_executed,
            dotnet_stderr: dotnet.stderr,
            forge_cli_exit_code,
            forge_cli_stdout,
            forge_cli_stderr,
            cli_matched,
        })
    }

    /// Compiles inline C# source and compares Microsoft `.NET 10 LTS` against `ForgeCLR`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if compilation or execution fails.
    pub fn compare_csharp_source(
        &self,
        program_name: &str,
        program_cs: &str,
        configuration: BuildConfiguration,
    ) -> Result<DifferentialOutcome> {
        let compiled = self.compile_csharp_source(program_name, program_cs, configuration)?;
        self.compare_compiled(&compiled)
    }

    /// Compiles an existing `.csproj` directory and compares Microsoft `.NET 10 LTS`
    /// against `ForgeCLR`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if compilation or execution fails.
    pub fn compare_csproj_dir(
        &self,
        project_dir: &Path,
        project_name: &str,
        configuration: BuildConfiguration,
    ) -> Result<DifferentialOutcome> {
        let compiled = self.compile_csproj_dir(project_dir, project_name, configuration)?;
        self.compare_compiled(&compiled)
    }
}

/// Returns the root directory of the FORGE Cargo workspace.
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if the
/// workspace root cannot be derived from `CARGO_MANIFEST_DIR`.
pub fn workspace_root() -> Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            ForgeError::tooling(
                612,
                "failed to resolve workspace root from CARGO_MANIFEST_DIR",
            )
        })
}

/// Builds (if needed) and returns the exact path to a Cargo workspace binary target
/// (such as `"forge-run"` or `"forge-native-window"`), honoring `CARGO_TARGET_DIR` and
/// the active build profile.
///
/// Results are cached in-process so each binary is resolved at most once per test run.
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if Cargo
/// fails to build or locate the binary executable.
pub fn resolve_workspace_binary(bin_name: &str) -> Result<PathBuf> {
    let cache = BINARY_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(bin_name)
        && cached.is_file()
    {
        return Ok(cached.clone());
    }

    let root = workspace_root()?;
    let manifest_path = root.join("Cargo.toml");
    let cargo_exe = std::env::var_os("CARGO").map_or_else(|| PathBuf::from("cargo"), PathBuf::from);

    let mut cmd = Command::new(&cargo_exe);
    cmd.args(["build", "--manifest-path"])
        .arg(&manifest_path)
        .args([
            "--bin",
            bin_name,
            "--message-format=json-render-diagnostics",
        ]);
    if cfg!(not(debug_assertions)) {
        cmd.arg("--release");
    }

    let output = cmd.output().map_err(|err| {
        ForgeError::tooling(613, format!("failed invoking cargo to locate `{bin_name}`"))
            .with_source(err)
    })?;

    if !output.status.success() {
        return Err(ForgeError::tooling(
            614,
            format!(
                "cargo build --bin {bin_name} failed with status {:?}",
                output.status.code()
            ),
        )
        .with_context(String::from_utf8_lossy(&output.stderr).into_owned()));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut executable: Option<PathBuf> = None;
    for line in stdout.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if value.get("reason").and_then(serde_json::Value::as_str) != Some("compiler-artifact") {
            continue;
        }
        let target_name = value
            .get("target")
            .and_then(|t| t.get("name"))
            .and_then(serde_json::Value::as_str);
        if target_name == Some(bin_name)
            && let Some(exe_path) = value.get("executable").and_then(serde_json::Value::as_str)
        {
            executable = Some(PathBuf::from(exe_path));
        }
    }

    let exe = executable.ok_or_else(|| {
        ForgeError::tooling(
            615,
            format!("cargo build JSON output did not report executable path for `{bin_name}`"),
        )
    })?;

    if let Ok(mut guard) = cache.lock() {
        guard.insert(bin_name.to_owned(), exe.clone());
    }

    Ok(exe)
}

fn run_dotnet_build(
    temp_dir: TempDirGuard,
    csproj_path: &Path,
    program_name: &str,
    configuration: BuildConfiguration,
) -> Result<CompiledAssembly> {
    let out_dir = temp_dir.path().join("out");
    let output = Command::new("dotnet")
        .args([
            "build",
            "--nologo",
            "-c",
            configuration.as_str(),
            "--output",
        ])
        .arg(&out_dir)
        .arg(csproj_path)
        .output()
        .map_err(|err| {
            ForgeError::tooling(606, "failed invoking `dotnet build`")
                .with_context(csproj_path.display().to_string())
                .with_source(err)
        })?;

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ForgeError::tooling(
            607,
            format!(
                "`dotnet build -c {configuration}` failed for `{program_name}` with status {:?}",
                output.status.code()
            ),
        )
        .with_context(format!("stdout:\n{stdout}\nstderr:\n{stderr}")));
    }

    let dll_path = out_dir.join(format!("{program_name}.dll"));
    if !dll_path.is_file() {
        return Err(ForgeError::tooling(
            608,
            format!(
                "expected compiled assembly not found after dotnet build: {}",
                dll_path.display()
            ),
        ));
    }

    Ok(CompiledAssembly {
        _temp_dir: temp_dir,
        program_name: program_name.to_owned(),
        configuration,
        dll_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differential_outcome_serializes_with_expected_schema() -> Result<()> {
        let outcome = DifferentialOutcome {
            program_name: String::from("ManagedHello"),
            configuration: BuildConfiguration::Debug.as_str().to_owned(),
            dotnet_exit_code: 0,
            forge_exit_code: 0,
            dotnet_stdout: String::from("Hello"),
            forge_stdout: String::from("Hello"),
            matched: true,
            forge_instructions_executed: 99,
            dotnet_stderr: String::new(),
            forge_cli_exit_code: Some(0),
            forge_cli_stdout: Some(String::from("Hello")),
            forge_cli_stderr: Some(String::new()),
            cli_matched: Some(true),
        };

        let json_val = serde_json::to_value(&outcome)
            .map_err(|err| ForgeError::tooling(699, "serialize failed").with_source(err))?;
        assert_eq!(json_val["program_name"], "ManagedHello");
        assert_eq!(json_val["configuration"], "Debug");
        assert_eq!(json_val["dotnet_exit_code"], 0);
        assert_eq!(json_val["forge_exit_code"], 0);
        assert_eq!(json_val["dotnet_stdout"], "Hello");
        assert_eq!(json_val["forge_stdout"], "Hello");
        assert_eq!(json_val["matched"], true);
        assert_eq!(json_val["forge_instructions_executed"], 99);
        Ok(())
    }

    #[test]
    fn build_configuration_all_covers_debug_and_release() {
        assert_eq!(
            BuildConfiguration::all(),
            [BuildConfiguration::Debug, BuildConfiguration::Release]
        );
        assert_eq!(BuildConfiguration::Debug.to_string(), "Debug");
        assert_eq!(BuildConfiguration::Release.to_string(), "Release");
    }
}
