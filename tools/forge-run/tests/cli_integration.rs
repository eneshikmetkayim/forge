//! End-to-end CLI integration tests for the `forge-run` standalone `ForgeCLR` runner.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_clr::PLATFORM_NEWLINE;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forge_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_fixture(
    temp_dir: &Path,
    project_name: &str,
    csproj: &str,
    program_cs: &str,
) -> Result<PathBuf, Box<dyn Error>> {
    let csproj_path = temp_dir.join(format!("{project_name}.csproj"));
    let program_path = temp_dir.join("Program.cs");
    fs::write(&csproj_path, csproj)?;
    fs::write(&program_path, program_cs)?;

    let out_dir = temp_dir.join("out");
    let output = Command::new("dotnet")
        .args(["build", "--configuration", "Release", "--output"])
        .arg(&out_dir)
        .arg(&csproj_path)
        .output()?;

    assert!(
        output.status.success(),
        "dotnet build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    Ok(out_dir.join(format!("{project_name}.dll")))
}

#[test]
fn forge_run_cli_executes_managed_hello_and_propagates_exit_code() -> Result<(), Box<dyn Error>> {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to locate workspace root")?;
    let fixture_dir = workspace_root.join("examples").join("managed-hello");
    let csproj = fs::read_to_string(fixture_dir.join("ManagedHello.csproj"))?;
    let program_cs = fs::read_to_string(fixture_dir.join("Program.cs"))?;

    let temp = TempDirGuard::create("forge_run_cli_hello")?;
    let dll_path = build_fixture(&temp.path, "ManagedHello", &csproj, &program_cs)?;

    let forge_run = env!("CARGO_BIN_EXE_forge-run");
    let output = Command::new(forge_run).arg(&dll_path).output()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "forge-run failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let nl = PLATFORM_NEWLINE;
    assert_eq!(
        stdout,
        format!("Hello from ForgeCLR!{nl}Sum(1..10) = 55{nl}Factorial(5) = 120{nl}Status: OK{nl}")
    );
    assert!(stderr.is_empty());

    // Verify step limit flag causes non-zero exit with clean diagnostic.
    let limited = Command::new(forge_run)
        .args(["--max-steps", "5"])
        .arg(&dll_path)
        .output()?;
    assert_eq!(limited.status.code(), Some(1));
    let limited_stderr = String::from_utf8_lossy(&limited.stderr);
    assert!(limited_stderr.contains("maximum instruction step limit"));
    Ok(())
}

#[test]
fn forge_run_cli_propagates_nonzero_managed_exit_code() -> Result<(), Box<dyn Error>> {
    let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>ExitCodeApp</AssemblyName>
  </PropertyGroup>
</Project>
"#;
    let program_cs = r#"using System;

public static class Program
{
    public static int Main()
    {
        Console.WriteLine("Returning 37");
        return 37;
    }
}
"#;

    let temp = TempDirGuard::create("forge_run_cli_exit37")?;
    let dll_path = build_fixture(&temp.path, "ExitCodeApp", csproj, program_cs)?;

    let forge_run = env!("CARGO_BIN_EXE_forge-run");
    let output = Command::new(forge_run).arg(&dll_path).output()?;

    assert_eq!(output.status.code(), Some(37));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("Returning 37{PLATFORM_NEWLINE}")
    );
    Ok(())
}

#[test]
fn forge_run_cli_supports_jit_and_tiered_modes() -> Result<(), Box<dyn Error>> {
    let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>TieredRunnerApp</AssemblyName>
  </PropertyGroup>
</Project>
"#;
    let program_cs = r#"using System;

public static class Program
{
    public static int Mix(int x)
    {
        return (x * 7) ^ (x + 13);
    }

    public static int Main()
    {
        int acc = 0;
        for (int i = 1; i <= 12; i++)
        {
            acc += Mix(i);
        }
        Console.WriteLine("Acc=" + acc.ToString());
        return 0;
    }
}
"#;

    let temp = TempDirGuard::create("forge_run_cli_tiered")?;
    let dll_path = build_fixture(&temp.path, "TieredRunnerApp", csproj, program_cs)?;
    let forge_run = env!("CARGO_BIN_EXE_forge-run");

    let interp_out = Command::new(forge_run)
        .args(["--interpreter"])
        .arg(&dll_path)
        .output()?;
    assert_eq!(interp_out.status.code(), Some(0));

    let jit_out = Command::new(forge_run)
        .args(["--jit"])
        .arg(&dll_path)
        .output()?;
    assert_eq!(jit_out.status.code(), Some(0));
    assert_eq!(jit_out.stdout, interp_out.stdout);

    let tiered_out = Command::new(forge_run)
        .args(["--tiered", "--hot-threshold", "2"])
        .arg(&dll_path)
        .output()?;
    assert_eq!(tiered_out.status.code(), Some(0));
    assert_eq!(tiered_out.stdout, interp_out.stdout);
    Ok(())
}
