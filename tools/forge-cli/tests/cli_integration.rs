//! End-to-end and offline template verification integration tests for `forge` (`tools/forge-cli`).

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_cli::{
    ALL_SUBCOMMANDS, AuditReport, BenchReport, BuildReport, CANONICAL_LAYERS, CheckReport,
    CompatReport, DoctorReport, InfoReport, InspectReport, PackReport, ProjectKind, RunReport,
    SbomReport, ScaffoldReport, TemplateListReport, TestReport,
};
use forge_foundation::{CompatibilityLevel, ExecutionPlane};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory removed automatically on drop.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "forge_cli_it_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn forge_bin() -> &'static str {
    env!("CARGO_BIN_EXE_forge")
}

fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("could not resolve FORGE workspace root from CARGO_MANIFEST_DIR")?;
    Ok(root.to_path_buf())
}

fn run_forge(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    let output = Command::new(forge_bin()).args(args).output()?;
    Ok(output)
}

fn assert_success(label: &str, output: &Output) {
    assert!(
        output.status.success(),
        "{label} failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn verify_offline_cargo_check(
    project_dir: &Path,
    repo_root: &Path,
    target_dir: &Path,
) -> Result<(), Box<dyn Error>> {
    fs::copy(repo_root.join("Cargo.lock"), project_dir.join("Cargo.lock"))?;

    let output = Command::new("cargo")
        .args(["check", "--offline", "--manifest-path"])
        .arg(project_dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(target_dir)
        .env_remove("CARGO_TARGET_DIR")
        .output()?;
    assert_success(
        &format!("cargo check --offline ({})", project_dir.display()),
        &output,
    );
    Ok(())
}

#[test]
fn cli_doctor_and_compat_emit_honest_json_and_text() -> Result<(), Box<dyn Error>> {
    let doctor_json_out = run_forge(&["doctor", "--json"])?;
    assert_success("forge doctor --json", &doctor_json_out);
    let doctor: DoctorReport = serde_json::from_slice(&doctor_json_out.stdout)?;
    assert!(doctor.rust.available, "expected rustc and cargo available");
    assert!(doctor.rust.rustc_version.is_some());
    assert!(doctor.rust.cargo_version.is_some());
    assert!(doctor.dotnet.available, "expected dotnet CLI available");
    assert!(
        doctor.dotnet.dotnet_10_lts_available,
        "expected .NET 10 LTS SDK installed: {:?}",
        doctor.dotnet.sdks
    );
    assert!(doctor.healthy);
    assert!(
        doctor
            .execution_planes
            .iter()
            .any(|p| p.plane == ExecutionPlane::RustNative && p.ready)
    );
    assert!(
        doctor
            .execution_planes
            .iter()
            .any(|p| p.plane == ExecutionPlane::ForgeClr && p.ready)
    );

    assert_eq!(doctor.workspace.license, "PolyForm-Noncommercial-1.0.0");

    let doctor_text_out = run_forge(&["doctor"])?;
    assert_success("forge doctor", &doctor_text_out);
    let doctor_text = String::from_utf8_lossy(&doctor_text_out.stdout);
    assert!(doctor_text.contains("FORGE Environment Doctor"));
    assert!(doctor_text.contains("READY"));
    assert!(doctor_text.contains("License:"));
    assert!(doctor_text.contains("PolyForm-Noncommercial-1.0.0"));

    let compat_json_out = run_forge(&["compat", "--json"])?;
    assert_success("forge compat --json", &compat_json_out);
    let compat: CompatReport = serde_json::from_slice(&compat_json_out.stdout)?;
    assert_eq!(compat.reference_runtime, ".NET 10 LTS");
    assert_eq!(compat.tiers.len(), 4);
    assert_eq!(compat.tiers[0].level, CompatibilityLevel::L1Cli);
    assert!(compat.tiers[0].status.contains("Core Subset"));
    assert!(compat.tiers[0].status.contains("Tier 1/2 JIT"));
    assert_eq!(compat.tiers[1].level, CompatibilityLevel::L2ModernDotNet);
    for token in ["CoreLib", "Reflection", "Multi-Threading", "Loopback HTTP"] {
        assert!(compat.tiers[1].status.contains(token));
    }
    for cap in [
        "Dictionary<K,V>",
        "System.IO.Path",
        "System.MathF",
        "BitConverter",
        "JsonSerializer",
        "forge-reflection",
        "HttpClient",
        "System.Threading.Thread",
        "Task.WhenAll",
        "[DllImport]",
    ] {
        assert!(
            compat.tiers[1]
                .verified_capabilities
                .iter()
                .any(|c| c.contains(cap))
        );
    }
    assert_eq!(compat.tiers[2].level, CompatibilityLevel::L3Framework);
    assert_eq!(compat.tiers[2].verified_percent, Some(0));
    assert!(compat.tiers[2].status.contains("0%"));
    assert_eq!(compat.tiers[3].level, CompatibilityLevel::L4Advanced);
    assert_eq!(compat.tiers[3].verified_percent, Some(0));
    assert!(compat.tiers[3].status.contains("0%"));
    for cap in [
        "Tier 2 optimizing JIT",
        "RtlAddFunctionTable",
        "UWOP_SAVE_XMM128",
        "SSE2",
        "write barriers",
    ] {
        assert!(
            compat.tiers[3]
                .verified_capabilities
                .iter()
                .any(|c| c.contains(cap))
        );
    }
    for area in ["WinUI 3", "Cranelift", "Reflection.Emit", "SIMD"] {
        assert!(compat.unsupported_areas.iter().any(|a| a.contains(area)));
    }

    let compat_text_out = run_forge(&["compat"])?;
    assert_success("forge compat", &compat_text_out);
    let compat_text = String::from_utf8_lossy(&compat_text_out.stdout);
    assert!(compat_text.contains("FORGE Compatibility Profile"));
    assert!(compat_text.contains("0% (Not Started)"));

    let list_json_out = run_forge(&["new", "--list", "--json"])?;
    assert_success("forge new --list --json", &list_json_out);
    let list: TemplateListReport = serde_json::from_slice(&list_json_out.stdout)?;
    assert_eq!(list.templates.len(), 6);
    Ok(())
}

#[test]
fn cli_managed_console_new_build_inspect_and_run_end_to_end() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("managed_console")?;
    let project_dir = tmp.path().join("demo-console");
    let project_dir_str = project_dir.to_string_lossy().into_owned();

    // 1. Scaffold managed-console project.
    let scaffold_out = run_forge(&[
        "new",
        "managed-console",
        &project_dir_str,
        "--name",
        "DemoConsole",
        "--json",
    ])?;
    assert_success("forge new managed-console", &scaffold_out);
    let scaffold: ScaffoldReport = serde_json::from_slice(&scaffold_out.stdout)?;
    assert_eq!(scaffold.template, "managed-console");
    assert_eq!(scaffold.execution_plane, ExecutionPlane::ForgeClr);
    assert_eq!(scaffold.project_name, "DemoConsole");
    assert!(project_dir.join("DemoConsole.csproj").is_file());
    assert!(project_dir.join("Program.cs").is_file());

    // 2. Verify overwrite protection without --force.
    let overwrite_err = run_forge(&["new", "managed-console", &project_dir_str])?;
    assert!(
        !overwrite_err.status.success(),
        "expected forge new to refuse non-empty directory without --force"
    );
    let stderr_text = String::from_utf8_lossy(&overwrite_err.stderr);
    assert!(stderr_text.contains("FORGE-TOOL-"));
    assert!(stderr_text.contains("--force"));

    // 3. Build with local .NET 10 SDK (zero NuGet packages, offline-safe).
    let csproj = project_dir.join("DemoConsole.csproj");
    let build_out = Command::new("dotnet")
        .args(["build"])
        .arg(&csproj)
        .args([
            "-c",
            "Release",
            "--nologo",
            "-p:RestoreIgnoreFailedSources=true",
        ])
        .output()?;
    assert_success("dotnet build DemoConsole", &build_out);

    let dll_path = project_dir
        .join("bin")
        .join("Release")
        .join("net10.0")
        .join("DemoConsole.dll");
    assert!(
        dll_path.is_file(),
        "expected compiled managed assembly at {}",
        dll_path.display()
    );
    let dll_str = dll_path.to_string_lossy().into_owned();

    // 4. Inspect with `forge inspect --disasm --json` and text mode.
    let inspect_json_out = run_forge(&["inspect", &dll_str, "--disasm", "--json"])?;
    assert_success("forge inspect --disasm --json", &inspect_json_out);
    let inspect: InspectReport = serde_json::from_slice(&inspect_json_out.stdout)?;
    let asm = inspect
        .assembly
        .as_ref()
        .ok_or("missing Assembly metadata")?;
    assert_eq!(asm.name, "DemoConsole");
    assert!(inspect.type_defs.iter().any(|t| t.name == "IWorkItem"));
    assert!(inspect.type_defs.iter().any(|t| t.name == "WorkItem"));
    let main_method = inspect
        .method_defs
        .iter()
        .find(|m| m.name == "Main")
        .ok_or("expected Main MethodDef")?;
    let main_disasm = main_method
        .disasm
        .as_ref()
        .ok_or("expected CIL disassembly for Main")?;
    assert!(main_disasm.instructions.len() > 5);

    let inspect_text_out = run_forge(&["inspect", &dll_str])?;
    assert_success("forge inspect", &inspect_text_out);
    assert!(
        String::from_utf8_lossy(&inspect_text_out.stdout)
            .contains("=== FORGE Assembly Inspection ===")
    );

    // 5. Execute on independent ForgeCLR via `forge run --json` and text mode.
    let run_json_out = run_forge(&["run", &dll_str, "--json"])?;
    assert_success("forge run --json", &run_json_out);
    let run_report: RunReport = serde_json::from_slice(&run_json_out.stdout)?;
    assert_eq!(run_report.execution_mode, "interpreter");
    assert_eq!(run_report.hot_call_threshold, None);
    assert_eq!(run_report.exit_code, 0);
    assert!(run_report.instructions_executed > 0);
    assert!(run_report.gc_stats.total_allocations > 0);
    assert!(
        run_report
            .stdout
            .contains("Hello from DemoConsole on ForgeCLR!")
    );
    assert!(run_report.stdout.contains("pe-loader:10"));
    assert!(run_report.stdout.contains("cil-interp:20"));
    assert!(run_report.stdout.contains("mark-sweep-gc:12"));
    assert!(run_report.stdout.contains("Finally: cleanup complete"));
    assert!(run_report.stdout.contains("TotalScore=42"));
    assert!(run_report.stdout.contains("Status: OK"));

    let run_text_out = run_forge(&["run", &dll_str])?;
    assert_success("forge run", &run_text_out);
    let run_text = String::from_utf8_lossy(&run_text_out.stdout);
    assert_eq!(run_text.as_ref(), run_report.stdout);

    Ok(())
}

#[test]
fn cli_native_service_and_native_web_compile_offline() -> Result<(), Box<dyn Error>> {
    let repo_root = workspace_root()?;
    let repo_root_str = repo_root.to_string_lossy().into_owned();
    let tmp = TempDir::new("native_frameworks")?;
    let shared_target = tmp.path().join("target");

    // 1. native-service
    let svc_dir = tmp.path().join("demo-service");
    let svc_dir_str = svc_dir.to_string_lossy().into_owned();
    let svc_out = run_forge(&[
        "new",
        "native-service",
        &svc_dir_str,
        "--forge-root",
        &repo_root_str,
        "--json",
    ])?;
    assert_success("forge new native-service", &svc_out);
    let svc_report: ScaffoldReport = serde_json::from_slice(&svc_out.stdout)?;
    assert_eq!(svc_report.template, "native-service");
    assert_eq!(svc_report.execution_plane, ExecutionPlane::RustNative);
    assert_eq!(svc_report.project_name, "demo-service");
    let svc_main_rs = fs::read_to_string(svc_dir.join("src").join("main.rs"))?;
    assert!(svc_main_rs.contains("OptionsMonitor"));
    assert!(svc_main_rs.contains("SupervisedHostBuilder"));
    assert!(svc_main_rs.contains("RestartPolicy"));
    assert!(svc_main_rs.contains("format_json_log_line"));
    verify_offline_cargo_check(&svc_dir, &repo_root, &shared_target)?;

    // 2. native-web (including `--template native-web` form)
    let web_dir = tmp.path().join("demo-web");
    let web_dir_str = web_dir.to_string_lossy().into_owned();
    let web_out = run_forge(&[
        "new",
        "--template",
        "native-web",
        &web_dir_str,
        "--forge-root",
        &repo_root_str,
        "--json",
    ])?;
    assert_success("forge new --template native-web", &web_out);
    let web_report: ScaffoldReport = serde_json::from_slice(&web_out.stdout)?;
    assert_eq!(web_report.template, "native-web");
    assert_eq!(web_report.execution_plane, ExecutionPlane::RustNative);
    assert_eq!(web_report.project_name, "demo-web");

    let web_main_rs = fs::read_to_string(web_dir.join("src").join("main.rs"))?;
    assert!(web_main_rs.contains("ObservabilityMiddleware"));
    assert!(web_main_rs.contains("ObservabilityState"));
    assert!(web_main_rs.contains("DEFAULT_METRICS_PATH"));
    assert!(web_main_rs.contains("mount_metrics_endpoint"));
    assert!(web_main_rs.contains("RequestIdMiddleware"));
    assert!(web_main_rs.contains("CompressionMiddleware"));
    assert!(web_main_rs.contains("with_gzip(true)"));
    assert!(web_main_rs.contains("HealthRegistry"));
    assert!(web_main_rs.contains("add_health_probes"));
    assert!(web_main_rs.contains("HEALTH_LIVE_PATH"));
    assert!(web_main_rs.contains("HEALTH_READY_PATH"));
    assert!(web_main_rs.contains("/metrics"));
    assert!(web_main_rs.contains("/health/live"));
    assert!(web_main_rs.contains("/health/ready"));
    assert!(web_main_rs.contains("CorsPolicy"));
    assert!(web_main_rs.contains("with_cors"));
    verify_offline_cargo_check(&web_dir, &repo_root, &shared_target)?;

    Ok(())
}

#[test]
fn cli_native_desktop_compiles_offline() -> Result<(), Box<dyn Error>> {
    let repo_root = workspace_root()?;
    let repo_root_str = repo_root.to_string_lossy().into_owned();
    let tmp = TempDir::new("native_desktop")?;
    let desktop_dir = tmp.path().join("demo-desktop");
    let desktop_dir_str = desktop_dir.to_string_lossy().into_owned();
    let target_dir = tmp.path().join("target");

    let desktop_out = run_forge(&[
        "new",
        "native-desktop",
        &desktop_dir_str,
        "--forge-root",
        &repo_root_str,
        "--json",
    ])?;
    assert_success("forge new native-desktop", &desktop_out);
    let desktop_report: ScaffoldReport = serde_json::from_slice(&desktop_out.stdout)?;
    assert_eq!(desktop_report.template, "native-desktop");
    assert_eq!(desktop_report.execution_plane, ExecutionPlane::RustNative);
    assert_eq!(desktop_report.project_name, "demo-desktop");

    let main_rs = fs::read_to_string(desktop_dir.join("src").join("main.rs"))?;
    assert!(main_rs.contains("forge_ui_d2d"));
    assert!(main_rs.contains("forge_ui_fluent"));
    assert!(!main_rs.contains("WinUI"));

    verify_offline_cargo_check(&desktop_dir, &repo_root, &target_dir)?;
    Ok(())
}

fn build_tiered_demo_dll(tmp: &TempDir) -> Result<String, Box<dyn Error>> {
    let project_dir = tmp.path().join("tiered-demo");
    fs::create_dir_all(&project_dir)?;

    let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>TieredDemo</AssemblyName>
  </PropertyGroup>
</Project>
"#;
    let program_cs = r#"using System;

public static class Program
{
    public static int ComputeStep(int x, int y)
    {
        int a = (x * 17) ^ (y * 31);
        return (a >> 2) + (x & 0xFF);
    }

    public static int Main()
    {
        int acc = 0;
        for (int i = 1; i <= 20; i++)
        {
            acc ^= ComputeStep(i * 3, i + 7);
        }
        Console.WriteLine("TieredAcc=" + acc.ToString());
        return 0;
    }
}
"#;
    let csproj_path = project_dir.join("TieredDemo.csproj");
    fs::write(&csproj_path, csproj)?;
    fs::write(project_dir.join("Program.cs"), program_cs)?;

    let build_out = Command::new("dotnet")
        .args(["build"])
        .arg(&csproj_path)
        .args([
            "-c",
            "Release",
            "--nologo",
            "-p:RestoreIgnoreFailedSources=true",
        ])
        .output()?;
    assert_success("dotnet build TieredDemo", &build_out);

    let dll_path = project_dir
        .join("bin")
        .join("Release")
        .join("net10.0")
        .join("TieredDemo.dll");
    Ok(dll_path.to_string_lossy().into_owned())
}

#[test]
fn cli_run_tiered_jit_promotes_hot_methods_and_emits_stats_json() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("tiered_jit_run")?;
    let dll_str = build_tiered_demo_dll(&tmp)?;

    // 1. Interpreter baseline
    let interp_out = run_forge(&["run", &dll_str, "--interpreter", "--json"])?;
    assert_success("forge run --interpreter --json", &interp_out);
    let interp_report: RunReport = serde_json::from_slice(&interp_out.stdout)?;
    assert_eq!(interp_report.execution_mode, "interpreter");
    assert_eq!(interp_report.exit_code, 0);
    assert!(interp_report.stdout.contains("TieredAcc="));
    assert_eq!(interp_report.tiered_stats.promoted_methods, 0);
    assert_eq!(interp_report.tiered_stats.tier1_jit_calls, 0);

    // 2. Tiered Tier 1 JIT with --hot-threshold 2
    let tiered_out = run_forge(&[
        "run",
        &dll_str,
        "--tiered",
        "--hot-threshold",
        "2",
        "--json",
    ])?;
    assert_success("forge run --tiered --hot-threshold 2 --json", &tiered_out);
    let tiered_report: RunReport = serde_json::from_slice(&tiered_out.stdout)?;
    assert_eq!(tiered_report.execution_mode, "tiered");
    assert_eq!(tiered_report.jit_opt_level.as_deref(), Some("tier1"));
    assert_eq!(tiered_report.hot_call_threshold, Some(2));
    assert_eq!(tiered_report.tiered_stats.tier2_promoted_methods, 0);
    assert_eq!(tiered_report.exit_code, interp_report.exit_code);
    assert_eq!(tiered_report.stdout, interp_report.stdout);
    assert!(
        tiered_report.tiered_stats.promoted_methods >= 1,
        "expected >= 1 promoted method, got {:?}",
        tiered_report.tiered_stats
    );
    assert!(
        tiered_report.tiered_stats.tier1_jit_calls > 0,
        "expected > 0 Tier 1 JIT calls, got {:?}",
        tiered_report.tiered_stats
    );
    assert!(
        tiered_report.tiered_stats.jit_cache_hits > 0,
        "expected > 0 JIT cache hits, got {:?}",
        tiered_report.tiered_stats
    );

    // 3. Eager --jit mode (falls back cleanly for Main with Console.WriteLine)
    let jit_out = run_forge(&["run", &dll_str, "--jit", "--json"])?;
    assert_success("forge run --jit --json", &jit_out);
    let jit_report: RunReport = serde_json::from_slice(&jit_out.stdout)?;
    assert_eq!(jit_report.execution_mode, "jit");
    assert_eq!(jit_report.jit_opt_level, None);
    assert_eq!(jit_report.exit_code, interp_report.exit_code);
    assert_eq!(jit_report.stdout, interp_report.stdout);

    Ok(())
}

#[test]
fn cli_run_tier2_jit_promotes_hot_methods_in_json_and_text_modes() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("tier2_jit_run")?;
    let dll_str = build_tiered_demo_dll(&tmp)?;

    let interp_out = run_forge(&["run", &dll_str, "--interpreter", "--json"])?;
    assert_success("forge run --interpreter --json", &interp_out);
    let interp_report: RunReport = serde_json::from_slice(&interp_out.stdout)?;

    // 1. Standalone `--tier2 --hot-threshold 2 --json`
    let tier2_out = run_forge(&["run", &dll_str, "--tier2", "--hot-threshold", "2", "--json"])?;
    assert_success("forge run --tier2 --hot-threshold 2 --json", &tier2_out);
    let tier2_report: RunReport = serde_json::from_slice(&tier2_out.stdout)?;
    assert_eq!(tier2_report.execution_mode, "tiered-tier2");
    assert_eq!(tier2_report.jit_opt_level.as_deref(), Some("tier2"));
    assert_eq!(tier2_report.hot_call_threshold, Some(2));
    assert_eq!(tier2_report.exit_code, interp_report.exit_code);
    assert_eq!(tier2_report.stdout, interp_report.stdout);
    assert!(
        tier2_report.tiered_stats.promoted_methods >= 1,
        "expected >= 1 promoted method under --tier2, got {:?}",
        tier2_report.tiered_stats
    );
    assert!(
        tier2_report.tiered_stats.tier2_promoted_methods >= 1,
        "expected >= 1 Tier 2 promoted method under --tier2, got {:?}",
        tier2_report.tiered_stats
    );
    assert!(
        tier2_report.tiered_stats.tier1_jit_calls > 0,
        "expected > 0 native JIT calls under --tier2, got {:?}",
        tier2_report.tiered_stats
    );
    assert!(
        tier2_report.tiered_stats.jit_cache_hits > 0,
        "expected > 0 JIT cache hits under --tier2, got {:?}",
        tier2_report.tiered_stats
    );

    // 2. Combined `--tiered --tier2 --hot-threshold=2` in text mode
    let tier2_text_out = run_forge(&["run", &dll_str, "--tiered", "--tier2", "--hot-threshold=2"])?;
    assert_success(
        "forge run --tiered --tier2 --hot-threshold=2",
        &tier2_text_out,
    );
    assert_eq!(
        String::from_utf8_lossy(&tier2_text_out.stdout).as_ref(),
        interp_report.stdout
    );
    let tier2_stderr = String::from_utf8_lossy(&tier2_text_out.stderr);
    assert!(
        tier2_stderr.contains("mode=tiered-tier2") && tier2_stderr.contains("opt_level=tier2"),
        "expected Tier 2 promotion summary on stderr, got: {tier2_stderr}"
    );
    assert!(
        tier2_stderr.contains("tier2=1"),
        "expected tier2=1 promoted method in stderr summary, got: {tier2_stderr}"
    );

    Ok(())
}

#[test]
fn cli_help_and_unknown_project_errors_for_build_and_test() -> Result<(), Box<dyn Error>> {
    // 1. Verify `forge --help` lists all 16 unified subcommands (including `init`, `clean`, `sbom`).
    let help_out = run_forge(&["--help"])?;
    assert_success("forge --help", &help_out);
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    assert_eq!(ALL_SUBCOMMANDS.len(), 16);
    for cmd in ALL_SUBCOMMANDS {
        assert!(
            help_text.contains(cmd),
            "expected `{cmd}` in `forge --help` output:\n{help_text}"
        );
    }
    assert!(help_text.contains("sbom"));

    let sbom_help = run_forge(&["help", "sbom"])?;
    assert_success("forge help sbom", &sbom_help);
    let sbom_help_text = String::from_utf8_lossy(&sbom_help.stdout);
    assert!(sbom_help_text.contains("forge sbom"));
    assert!(sbom_help_text.contains("--out <path>"));
    assert!(sbom_help_text.contains("--deterministic-timestamp"));

    let info_help = run_forge(&["help", "info"])?;
    assert_success("forge help info", &info_help);
    assert!(String::from_utf8_lossy(&info_help.stdout).contains("forge info"));

    let audit_help = run_forge(&["help", "audit"])?;
    assert_success("forge help audit", &audit_help);
    assert!(String::from_utf8_lossy(&audit_help.stdout).contains("forge audit"));

    let check_help = run_forge(&["check", "--help"])?;
    assert_success("forge check --help", &check_help);
    assert!(String::from_utf8_lossy(&check_help.stdout).contains("forge check"));

    let bench_help = run_forge(&["bench", "--help"])?;
    assert_success("forge bench --help", &bench_help);
    let bench_help_text = String::from_utf8_lossy(&bench_help.stdout);
    assert!(bench_help_text.contains("--smoke"));
    assert!(bench_help_text.contains("--filter <substring>"));
    assert!(bench_help_text.contains("--warmup <n>"));
    assert!(bench_help_text.contains("--iterations <n>"));
    assert!(bench_help_text.contains("--json"));

    // Invalid `forge bench` CLI arguments surface clean structured tooling errors.
    for bad_args in [
        &["bench", "--iterations", "0"][..],
        &["bench", "--warmup", "not_a_number"][..],
        &["bench", "--filter", "   "][..],
        &["bench", "--unknown-flag"][..],
    ] {
        let bad_bench = run_forge(bad_args)?;
        assert!(
            !bad_bench.status.success(),
            "expected failure for `forge {}`",
            bad_args.join(" ")
        );
        assert!(
            String::from_utf8_lossy(&bad_bench.stderr).contains("FORGE-TOOL-"),
            "expected structured FORGE-TOOL- error for `forge {}`, got:\n{}",
            bad_args.join(" "),
            String::from_utf8_lossy(&bad_bench.stderr)
        );
    }

    let pack_help = run_forge(&["help", "pack"])?;
    assert_success("forge help pack", &pack_help);
    let pack_help_text = String::from_utf8_lossy(&pack_help.stdout);
    assert!(pack_help_text.contains("forge pack"));
    assert!(pack_help_text.contains("--binary"));
    assert!(pack_help_text.contains("--output-dir"));
    assert!(pack_help_text.contains("--license-file"));
    assert!(pack_help_text.contains("--third-party-notices"));
    assert!(pack_help_text.contains("--msix-publisher"));
    assert!(pack_help_text.contains("--msix-name"));
    assert!(pack_help_text.contains("--with-sbom"));

    // 2. Unknown project directory fails cleanly with structured ForgeError.
    let tmp = TempDir::new("workflows_unknown")?;
    let empty_dir = tmp.path().join("empty-project");
    fs::create_dir_all(&empty_dir)?;
    let empty_str = empty_dir.to_string_lossy().into_owned();
    let unknown_build = run_forge(&["build", "--path", &empty_str])?;
    assert!(!unknown_build.status.success());
    assert!(String::from_utf8_lossy(&unknown_build.stderr).contains("FORGE-TOOL-"));

    let unknown_test = run_forge(&["test", "--path", &empty_str, "--json"])?;
    assert!(!unknown_test.status.success());
    assert!(String::from_utf8_lossy(&unknown_test.stderr).contains("FORGE-TOOL-"));

    let unknown_check = run_forge(&["check", "--path", &empty_str, "--json"])?;
    assert!(!unknown_check.status.success());
    assert!(String::from_utf8_lossy(&unknown_check.stderr).contains("FORGE-TOOL-"));
    Ok(())
}

#[test]
fn cli_build_and_test_workflows_managed_and_native_end_to_end() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("workflows")?;

    // 1. Managed .NET project: `forge new managed-console` + `forge build --release --json`.
    let managed_dir = tmp.path().join("workflow-managed");
    let managed_str = managed_dir.to_string_lossy().into_owned();
    let scaffold_out = run_forge(&[
        "new",
        "managed-console",
        &managed_str,
        "--name",
        "WorkflowManaged",
    ])?;
    assert_success("forge new managed-console", &scaffold_out);

    let managed_build_out = run_forge(&["build", "--path", &managed_str, "--release", "--json"])?;
    assert_success("forge build managed --release --json", &managed_build_out);
    let managed_build: BuildReport = serde_json::from_slice(&managed_build_out.stdout)?;
    assert_eq!(managed_build.project_kind, ProjectKind::ManagedDotnet);
    assert_eq!(managed_build.execution_plane, ExecutionPlane::ForgeClr);
    assert_eq!(managed_build.project_name, "WorkflowManaged");
    assert_eq!(managed_build.profile, "release");
    assert!(managed_build.success);
    assert_eq!(managed_build.exit_code, 0);
    assert!(
        managed_build
            .artifacts
            .iter()
            .any(|a| a.ends_with("WorkflowManaged.dll")),
        "expected WorkflowManaged.dll in artifacts: {:?}",
        managed_build.artifacts
    );

    // 2. Rust-native project (zero external deps, 100% offline): `forge build` and `forge test`.
    let rust_dir = tmp.path().join("workflow-native");
    fs::create_dir_all(rust_dir.join("src"))?;
    fs::write(
        rust_dir.join("Cargo.toml"),
        "[workspace]\n\n[package]\nname = \"workflow-native\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(
        rust_dir.join("src").join("main.rs"),
        "fn add(a: i32, b: i32) -> i32 { a + b }\nfn main() { let _ = add(20, 22); }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn adds_numbers() { assert_eq!(add(20, 22), 42); }\n}\n",
    )?;
    let rust_str = rust_dir.to_string_lossy().into_owned();

    let rust_build_out = Command::new(forge_bin())
        .args(["build", "--path", &rust_str, "--json"])
        .env("CARGO_NET_OFFLINE", "true")
        .env_remove("CARGO_TARGET_DIR")
        .output()?;
    assert_success("forge build rust-native --json", &rust_build_out);
    let rust_build: BuildReport = serde_json::from_slice(&rust_build_out.stdout)?;
    assert_eq!(rust_build.project_kind, ProjectKind::RustNative);
    assert_eq!(rust_build.execution_plane, ExecutionPlane::RustNative);
    assert_eq!(rust_build.project_name, "workflow-native");
    assert_eq!(rust_build.profile, "debug");
    assert!(rust_build.success);
    assert_eq!(rust_build.exit_code, 0);
    assert!(
        !rust_build.artifacts.is_empty(),
        "expected discovered native build artifact: {rust_build:?}"
    );

    let rust_test_out = Command::new(forge_bin())
        .args(["test", "--path", &rust_str, "--json"])
        .env("CARGO_NET_OFFLINE", "true")
        .env_remove("CARGO_TARGET_DIR")
        .output()?;
    assert_success("forge test rust-native --json", &rust_test_out);
    let rust_test: TestReport = serde_json::from_slice(&rust_test_out.stdout)?;
    assert_eq!(rust_test.project_kind, ProjectKind::RustNative);
    assert_eq!(rust_test.execution_plane, ExecutionPlane::RustNative);
    assert_eq!(rust_test.project_name, "workflow-native");
    assert!(rust_test.success);
    assert_eq!(rust_test.exit_code, 0);
    assert!(
        rust_test.summary.contains("1 passed"),
        "expected summary with 1 passed, got: {}",
        rust_test.summary
    );

    // 3. Text mode smoke check for `forge test`.
    let text_test_out = Command::new(forge_bin())
        .args(["test", "--path", &rust_str])
        .env("CARGO_NET_OFFLINE", "true")
        .env_remove("CARGO_TARGET_DIR")
        .output()?;
    assert_success("forge test rust-native text", &text_test_out);
    let text_out_str = String::from_utf8_lossy(&text_test_out.stdout);
    assert!(text_out_str.contains("=== FORGE Test ==="));
    assert!(text_out_str.contains("PASSED"));

    Ok(())
}

#[test]
fn cli_check_workflow_verifies_rust_and_managed_projects_end_to_end() -> Result<(), Box<dyn Error>>
{
    let tmp = TempDir::new("check_workflows")?;

    // 1. Cleanly formatted Rust-native project passes `forge check --json` and text mode.
    let rust_dir = tmp.path().join("check-native");
    fs::create_dir_all(rust_dir.join("src"))?;
    fs::write(
        rust_dir.join("Cargo.toml"),
        "[workspace]\n\n[package]\nname = \"check-native\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(
        rust_dir.join("src").join("main.rs"),
        "fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\nfn main() {\n    let _ = add(20, 22);\n}\n",
    )?;
    let rust_str = rust_dir.to_string_lossy().into_owned();

    let rust_check_out = Command::new(forge_bin())
        .args(["check", "--path", &rust_str, "--json"])
        .env("CARGO_NET_OFFLINE", "true")
        .env_remove("CARGO_TARGET_DIR")
        .output()?;
    assert_success("forge check rust-native --json", &rust_check_out);
    let rust_report: CheckReport = serde_json::from_slice(&rust_check_out.stdout)?;
    assert_eq!(rust_report.project_kind, ProjectKind::RustNative);
    assert_eq!(rust_report.execution_plane, ExecutionPlane::RustNative);
    assert!(rust_report.success);
    assert_eq!(rust_report.exit_code, 0);
    assert_eq!(rust_report.steps.len(), 2);
    assert_eq!(rust_report.steps[0].name, "fmt");
    assert!(rust_report.steps[0].success);
    assert_eq!(rust_report.steps[1].name, "clippy");
    assert!(rust_report.steps[1].success);

    let rust_check_text = Command::new(forge_bin())
        .args(["check", "--path", &rust_str])
        .env("CARGO_NET_OFFLINE", "true")
        .env_remove("CARGO_TARGET_DIR")
        .output()?;
    assert_success("forge check rust-native text", &rust_check_text);
    let text_str = String::from_utf8_lossy(&rust_check_text.stdout);
    assert!(text_str.contains("=== FORGE Check ==="));
    assert!(text_str.contains("PASSED"));

    // 2. Unformatted Rust-native project reports fmt failure cleanly with non-zero exit code.
    fs::write(
        rust_dir.join("src").join("main.rs"),
        "fn main(){let _=1+2;}\n",
    )?;
    let bad_fmt_out = Command::new(forge_bin())
        .args(["check", "--path", &rust_str, "--json"])
        .env("CARGO_NET_OFFLINE", "true")
        .env_remove("CARGO_TARGET_DIR")
        .output()?;
    assert!(!bad_fmt_out.status.success());
    let bad_fmt_report: CheckReport = serde_json::from_slice(&bad_fmt_out.stdout)?;
    assert!(!bad_fmt_report.success);
    assert_ne!(bad_fmt_report.exit_code, 0);
    assert!(!bad_fmt_report.steps[0].success);

    // 3. Managed .NET project passes `forge check --json` (`dotnet build --no-incremental --warnaserror`).
    let managed_dir = tmp.path().join("check-managed");
    let managed_str = managed_dir.to_string_lossy().into_owned();
    let scaffold_out = run_forge(&[
        "new",
        "managed-console",
        &managed_str,
        "--name",
        "CheckManaged",
    ])?;
    assert_success("forge new managed-console for check", &scaffold_out);

    let managed_check_out = run_forge(&["check", "--path", &managed_str, "--json"])?;
    assert_success("forge check managed --json", &managed_check_out);
    let managed_report: CheckReport = serde_json::from_slice(&managed_check_out.stdout)?;
    assert_eq!(managed_report.project_kind, ProjectKind::ManagedDotnet);
    assert_eq!(managed_report.execution_plane, ExecutionPlane::ForgeClr);
    assert!(managed_report.success);
    assert_eq!(managed_report.exit_code, 0);
    assert_eq!(managed_report.steps.len(), 1);
    assert_eq!(managed_report.steps[0].name, "dotnet-build");
    assert!(managed_report.steps[0].success);
    Ok(())
}

#[test]
fn cli_bench_smoke_forwards_structured_release_results() -> Result<(), Box<dyn Error>> {
    let repo_root = workspace_root()?;
    let bench_out = Command::new(forge_bin())
        .args([
            "bench",
            "--smoke",
            "--filter",
            "fib_iter",
            "--warmup",
            "0",
            "--iterations",
            "1",
            "--json",
        ])
        .current_dir(&repo_root)
        .env("CARGO_NET_OFFLINE", "true")
        .output()?;
    assert_success("forge bench --smoke --filter fib_iter --json", &bench_out);

    let report: BenchReport = serde_json::from_slice(&bench_out.stdout)?;
    assert!(report.success);
    assert_eq!(report.exit_code, 0);
    assert!(
        report
            .command
            .windows(2)
            .any(|pair| pair == ["-p", "forge-bench"])
    );
    let results = report
        .results
        .as_ref()
        .ok_or("expected parsed forge-bench JSON results")?;
    assert_eq!(results["build_profile"], "release");
    let kernels = results["kernels"]
        .as_array()
        .ok_or("expected kernels array in forge-bench JSON")?;
    assert_eq!(kernels.len(), 1);
    assert_eq!(kernels[0]["name"], "fib_iter");
    assert!(kernels[0]["tier2_bounds_checks_eliminated"].is_u64());
    assert!(kernels[0]["tier2_cse_eliminated"].is_u64());
    Ok(())
}

#[test]
fn cli_pack_stages_self_verified_release_bundle_end_to_end() -> Result<(), Box<dyn Error>> {
    let repo_root = workspace_root()?;
    let tmp = TempDir::new("pack_e2e")?;
    let json_out_dir = tmp.path().join("json-release");
    let json_out_str = json_out_dir.to_string_lossy().into_owned();

    // Omit --license-file and --third-party-notices to prove workspace root auto-defaulting.
    let pack_json_out = Command::new(forge_bin())
        .args([
            "pack",
            "--binary",
            forge_bin(),
            "--output-dir",
            &json_out_str,
            "--name",
            "forge-cli-e2e",
            "--version",
            "0.1.0",
            "--msix-publisher",
            "CN=FORGE Dev",
            "--msix-name",
            "Forge.CliE2E",
            "--json",
        ])
        .current_dir(&repo_root)
        .env("CARGO_NET_OFFLINE", "true")
        .output()?;
    assert_success("forge pack --json", &pack_json_out);

    let report: PackReport = serde_json::from_slice(&pack_json_out.stdout)?;
    assert!(report.success);
    assert_eq!(report.exit_code, 0);
    assert!(
        report
            .command
            .windows(2)
            .any(|pair| pair == ["-p", "forge-pack"])
    );
    assert!(report.command.iter().any(|arg| arg == "stage"));

    let release = report
        .release
        .as_ref()
        .ok_or("expected parsed StageReleaseReport JSON in PackReport::release")?;
    assert_eq!(release["name"], "forge-cli-e2e");
    assert_eq!(release["version"], "0.1.0");
    assert_eq!(release["bundle_filename"], "forge-cli-e2e-0.1.0.zip");
    assert_eq!(release["manifest_included"], true);
    assert_eq!(release["verified"], true);
    let staged_binaries = release["staged_binaries"]
        .as_array()
        .ok_or("expected staged_binaries array")?;
    assert_eq!(staged_binaries.len(), 1);
    let verified_count = release["verified_entry_count"]
        .as_u64()
        .ok_or("expected verified_entry_count")?;
    assert!(verified_count >= 4);

    assert!(json_out_dir.join("forge-cli-e2e-0.1.0.zip").is_file());
    assert!(json_out_dir.join("SHA256SUMS.txt").is_file());

    // Text mode smoke verification into a separate temp directory (cleaned up on drop).
    let text_out_dir = tmp.path().join("text-release");
    let text_out_str = text_out_dir.to_string_lossy().into_owned();
    let pack_text_out = Command::new(forge_bin())
        .args([
            "pack",
            "--binary",
            forge_bin(),
            "--output-dir",
            &text_out_str,
            "--name",
            "forge-cli-text",
            "--version",
            "0.1.0",
        ])
        .current_dir(&repo_root)
        .env("CARGO_NET_OFFLINE", "true")
        .output()?;
    assert_success("forge pack (text)", &pack_text_out);
    let text = String::from_utf8_lossy(&pack_text_out.stdout);
    assert!(text.contains("=== FORGE Pack ==="));
    assert!(text.contains("SUCCEEDED"));
    assert!(text.contains("Staged release bundle:"));
    assert!(text_out_dir.join("forge-cli-text-0.1.0.zip").is_file());
    assert!(text_out_dir.join("SHA256SUMS.txt").is_file());
    Ok(())
}

#[test]
fn cli_info_and_audit_verify_real_and_simulated_workspaces_end_to_end() -> Result<(), Box<dyn Error>>
{
    let repo_root = workspace_root()?;
    let repo_root_str = repo_root.to_string_lossy().into_owned();

    // 1. `forge info --path <repo_root> --json` and text mode.
    let info_json_out = run_forge(&["info", "--path", &repo_root_str, "--json"])?;
    assert_success("forge info --json", &info_json_out);
    let info: InfoReport = serde_json::from_slice(&info_json_out.stdout)?;
    assert_eq!(info.codename, "FORGE");
    assert_eq!(info.license, "PolyForm-Noncommercial-1.0.0");
    assert!(info.total_crates >= 40);
    assert_eq!(info.subcommands.len(), 16);
    for cmd in ALL_SUBCOMMANDS {
        assert!(
            info.subcommands.iter().any(|c| c == cmd),
            "missing subcommand '{cmd}' in forge info"
        );
    }
    for layer in CANONICAL_LAYERS {
        assert!(
            info.layer_counts.contains_key(layer),
            "missing layer '{layer}' in forge info"
        );
    }

    let info_text_out = run_forge(&["info", "--path", &repo_root_str])?;
    assert_success("forge info", &info_text_out);
    let info_text = String::from_utf8_lossy(&info_text_out.stdout);
    assert!(info_text.contains("=== FORGE Workspace Info ==="));
    assert!(info_text.contains("PolyForm-Noncommercial-1.0.0"));
    assert!(info_text.contains("CLI Subcommands (16):"));

    // 2. `forge audit --path <repo_root> --json` and text mode pass on real FORGE workspace.
    let audit_json_out = run_forge(&["audit", "--path", &repo_root_str, "--json"])?;
    assert_success("forge audit --json", &audit_json_out);
    let audit: AuditReport = serde_json::from_slice(&audit_json_out.stdout)?;
    assert!(
        audit.passed,
        "expected audit to pass on FORGE workspace: {audit:?}"
    );
    assert_eq!(audit.exit_code, 0);
    assert_eq!(audit.workspace_crate_count, info.total_crates);
    assert!(audit.normal_internal_edges > 0);
    assert!(audit.checks.len() >= 6);
    assert!(audit.checks.iter().all(|check| check.passed));

    let audit_text_out = run_forge(&["audit", "--path", &repo_root_str])?;
    assert_success("forge audit", &audit_text_out);
    let audit_text = String::from_utf8_lossy(&audit_text_out.stdout);
    assert!(audit_text.contains("=== FORGE Workspace Audit ==="));
    assert!(audit_text.contains("PASSED"));

    // 3. Simulated workspace missing LICENSE & THIRD_PARTY_NOTICES.txt with bad crate license
    //    fails `forge audit --json` cleanly with non-zero exit code.
    let tmp = TempDir::new("audit_bad_ws")?;
    let bad_crate_src = tmp.path().join("crates").join("demo-bad").join("src");
    fs::create_dir_all(&bad_crate_src)?;
    fs::write(
        tmp.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/demo-bad\"]\n",
    )?;
    fs::write(
        tmp.path()
            .join("crates")
            .join("demo-bad")
            .join("Cargo.toml"),
        "[package]\nname = \"demo-bad\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n",
    )?;
    fs::write(bad_crate_src.join("lib.rs"), "")?;

    let bad_dir_str = tmp.path().to_string_lossy().into_owned();
    let bad_audit_out = run_forge(&["audit", "--path", &bad_dir_str, "--json"])?;
    assert!(
        !bad_audit_out.status.success(),
        "expected forge audit to exit non-zero on workspace missing LICENSE"
    );
    let bad_report: AuditReport = serde_json::from_slice(&bad_audit_out.stdout)?;
    assert!(!bad_report.passed);
    assert_eq!(bad_report.exit_code, 1);
    assert_eq!(bad_report.workspace_crate_count, 1);
    assert!(
        bad_report
            .checks
            .iter()
            .any(|c| c.name == "license_file" && !c.passed)
    );
    assert!(
        bad_report
            .checks
            .iter()
            .any(|c| c.name == "third_party_notices" && !c.passed)
    );
    assert!(
        bad_report
            .checks
            .iter()
            .any(|c| c.name == "workspace_crate_licenses" && !c.passed)
    );
    Ok(())
}

#[test]
fn cli_sbom_generates_deterministic_spdx_2_3_json_end_to_end() -> Result<(), Box<dyn Error>> {
    let repo_root = workspace_root()?;
    let tmp = TempDir::new("phase28a_sbom")?;

    let first_path = tmp.path().join("sbom-first.spdx.json");
    let second_path = tmp.path().join("sbom-second.spdx.json");
    let first_arg = first_path.to_string_lossy().into_owned();
    let second_arg = second_path.to_string_lossy().into_owned();

    let first_out = Command::new(forge_bin())
        .args([
            "sbom",
            "--out",
            &first_arg,
            "--deterministic-timestamp",
            "2026-01-01T00:00:00Z",
        ])
        .current_dir(&repo_root)
        .env("CARGO_NET_OFFLINE", "true")
        .output()?;
    assert_success("forge sbom --out <temp>", &first_out);
    let first_stdout = String::from_utf8_lossy(&first_out.stdout);
    assert!(first_stdout.contains("=== FORGE SBOM ==="));
    assert!(first_stdout.contains("SUCCEEDED"));

    let second_out = Command::new(forge_bin())
        .args([
            "sbom",
            "--out",
            &second_arg,
            "--deterministic-timestamp=2026-01-01T00:00:00Z",
            "--json",
        ])
        .current_dir(&repo_root)
        .env("CARGO_NET_OFFLINE", "true")
        .output()?;
    assert_success("forge sbom --out <temp> --json", &second_out);
    let sbom_report: SbomReport = serde_json::from_slice(&second_out.stdout)?;
    assert!(sbom_report.success);
    assert_eq!(sbom_report.exit_code, 0);
    assert!(
        sbom_report
            .command
            .windows(2)
            .any(|pair| pair == ["-p", "forge-pack"])
    );
    assert!(sbom_report.command.iter().any(|arg| arg == "sbom"));

    let first_bytes = fs::read(&first_path)?;
    let second_bytes = fs::read(&second_path)?;
    assert_eq!(
        first_bytes, second_bytes,
        "expected byte-for-byte deterministic SPDX 2.3 JSON from `forge sbom`"
    );

    let spdx: serde_json::Value = serde_json::from_slice(&first_bytes)?;
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
    assert_eq!(spdx["dataLicense"], "CC0-1.0");
    assert_eq!(spdx["creationInfo"]["created"], "2026-01-01T00:00:00Z");
    let spdx_text = String::from_utf8(first_bytes)?;
    assert!(spdx_text.contains("PolyForm-Noncommercial-1.0.0"));
    let packages = spdx["packages"]
        .as_array()
        .ok_or("expected packages array in SPDX 2.3 JSON")?;
    assert!(
        packages.len() >= 100,
        "expected >= 100 packages in FORGE SPDX 2.3 SBOM, found {}",
        packages.len()
    );
    Ok(())
}

#[test]
fn cli_pack_stage_with_sbom_forwards_flag_end_to_end() -> Result<(), Box<dyn Error>> {
    let repo_root = workspace_root()?;
    let tmp = TempDir::new("phase28a_pack_sbom")?;
    let stage_out_dir = tmp.path().join("stage-with-sbom");
    let stage_out_str = stage_out_dir.to_string_lossy().into_owned();

    let pack_out = Command::new(forge_bin())
        .args([
            "pack",
            "stage",
            "--with-sbom",
            "--binary",
            forge_bin(),
            "--output-dir",
            &stage_out_str,
            "--name",
            "forge-cli-sbom-e2e",
            "--version",
            "0.1.0",
            "--json",
        ])
        .current_dir(&repo_root)
        .env("CARGO_NET_OFFLINE", "true")
        .output()?;
    assert_success("forge pack stage --with-sbom --json", &pack_out);

    let pack_report: PackReport = serde_json::from_slice(&pack_out.stdout)?;
    assert!(pack_report.success);
    assert_eq!(pack_report.exit_code, 0);
    assert!(pack_report.command.iter().any(|arg| arg == "stage"));
    assert!(pack_report.command.iter().any(|arg| arg == "--with-sbom"));
    let release = pack_report
        .release
        .as_ref()
        .ok_or("expected StageReleaseReport JSON in PackReport::release")?;
    assert_eq!(release["sbom_included"], true);
    assert_eq!(release["verified"], true);
    let sbom_pkg_count = release["sbom_package_count"]
        .as_u64()
        .ok_or("expected sbom_package_count in release report")?;
    assert!(
        sbom_pkg_count >= 100,
        "expected >= 100 SBOM packages in staged release, found {sbom_pkg_count}"
    );
    Ok(())
}
