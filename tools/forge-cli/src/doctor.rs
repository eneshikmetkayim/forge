//! Implementation of `forge doctor [--json]` environment diagnostics.

use core::fmt::Write as _;
use std::process::Command;

use forge_foundation::{ExecutionPlane, PlatformTarget, WorkspaceInfo};
use serde::{Deserialize, Serialize};

/// Minimum supported Rust version for the FORGE workspace.
pub const REQUIRED_RUST_MSRV: &str = "1.100.0";

/// Readiness status of one FORGE execution plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPlaneReadiness {
    /// Execution plane identifier (`rust_native` or `forge_clr`).
    pub plane: ExecutionPlane,
    /// Whether the plane is compiled and ready in this CLI build.
    pub ready: bool,
    /// Concise capability summary for this plane.
    pub summary: String,
}

/// Host operating system and CPU architecture snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEnvironment {
    /// Host operating system (`windows`, `linux`, `macos`, `other`).
    pub os: String,
    /// Host CPU architecture (`x86_64`, `aarch64`, `other`).
    pub arch: String,
    /// Host native ABI (`msvc`, `gnu`, `other`).
    pub abi: String,
    /// Canonical Rust target triple.
    pub target_triple: String,
    /// Whether this host matches FORGE's primary Windows 11 x64 MSVC target.
    pub is_primary_target: bool,
}

/// Installed Rust and Cargo toolchain probe result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustToolchainReport {
    /// Whether both `rustc` and `cargo` executed successfully.
    pub available: bool,
    /// Output of `rustc --version`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rustc_version: Option<String>,
    /// Output of `cargo --version`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cargo_version: Option<String>,
    /// Workspace MSRV declared in root `Cargo.toml`.
    pub required_msrv: String,
}

/// Single installed `.NET` SDK discovered via `dotnet --list-sdks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DotnetSdkEntry {
    /// SDK semantic version string (for example `"10.0.405"`).
    pub version: String,
    /// Installation directory reported by `dotnet --list-sdks`.
    pub path: String,
}

/// Installed `.NET` SDK probe result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DotnetSdkReport {
    /// Whether `dotnet --list-sdks` executed successfully.
    pub available: bool,
    /// Whether at least one `.NET 10` (`10.x`) SDK is installed.
    pub dotnet_10_lts_available: bool,
    /// All installed `.NET` SDKs reported by `dotnet --list-sdks`.
    pub sdks: Vec<DotnetSdkEntry>,
}

/// Workspace version and reference metadata snapshot included in [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorWorkspaceReport {
    /// Project codename (`"FORGE"`).
    pub codename: String,
    /// Workspace version from [`WorkspaceInfo::current`].
    pub version: String,
    /// Reference behavioral runtime (`".NET 10 LTS"`).
    pub reference_runtime: String,
    /// Normative specification (`"ECMA-335 6th Edition"`).
    pub normative_spec: String,
    /// SPDX license expression.
    pub license: String,
    /// Primary supported platform target triple.
    pub primary_target: String,
}

/// Structured machine-readable output of `forge doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Overall environment readiness (`true` when Rust, Cargo, and `.NET 10` SDK are present).
    pub healthy: bool,
    /// Host OS, architecture, and ABI metadata.
    pub host: HostEnvironment,
    /// FORGE workspace identity and reference runtime metadata.
    pub workspace: DoctorWorkspaceReport,
    /// Readiness of FORGE's strictly separated execution planes.
    pub execution_planes: Vec<ExecutionPlaneReadiness>,
    /// Rust and Cargo toolchain probe result.
    pub rust: RustToolchainReport,
    /// `.NET` SDK probe result.
    pub dotnet: DotnetSdkReport,
}

/// Probes the local host environment and builds an honest [`DoctorReport`].
pub fn run_doctor() -> DoctorReport {
    let target = PlatformTarget::current_compiled();
    let info = WorkspaceInfo::current();

    let rustc_version = probe_command_first_line("rustc", &["--version"]);
    let cargo_version = probe_command_first_line("cargo", &["--version"]);
    let rust_available = rustc_version.is_some() && cargo_version.is_some();

    let dotnet_output = probe_command_stdout("dotnet", &["--list-sdks"]);
    let (dotnet_available, sdks) = match dotnet_output {
        Some(stdout) => (true, parse_dotnet_sdks(&stdout)),
        None => (false, Vec::new()),
    };
    let dotnet_10_lts_available = sdks.iter().any(|sdk| is_dotnet_10_version(&sdk.version));

    let healthy = rust_available && dotnet_available && dotnet_10_lts_available;

    DoctorReport {
        healthy,
        host: HostEnvironment {
            os: target.os().as_str().to_owned(),
            arch: target.arch().as_str().to_owned(),
            abi: target.abi().as_str().to_owned(),
            target_triple: target.target_triple().to_owned(),
            is_primary_target: target.is_primary_forge_target(),
        },
        workspace: DoctorWorkspaceReport {
            codename: info.codename().to_owned(),
            version: info.workspace_version().to_owned(),
            reference_runtime: info.reference_runtime().to_owned(),
            normative_spec: info.normative_spec().to_owned(),
            license: info.license().to_owned(),
            primary_target: info.primary_target().to_string(),
        },
        execution_planes: vec![
            ExecutionPlaneReadiness {
                plane: ExecutionPlane::RustNative,
                ready: true,
                summary: String::from(
                    "Ready (AOT Rust crates, service/web/auth/openapi/data frameworks, Direct2D/Fluent 2 desktop stack)",
                ),
            },
            ExecutionPlaneReadiness {
                plane: ExecutionPlane::ForgeClr,
                ready: true,
                summary: String::from(
                    "Ready (Independent pure-Rust ECMA-335 CIL interpreter, multi-threaded runtime, custom Windows x64 Tier 1+2 JIT, EH, generics, mark-sweep GC, reflection, System.Text.Json, loopback HttpClient, async/await, Win64 P/Invoke)",
                ),
            },
        ],
        rust: RustToolchainReport {
            available: rust_available,
            rustc_version,
            cargo_version,
            required_msrv: String::from(REQUIRED_RUST_MSRV),
        },
        dotnet: DotnetSdkReport {
            available: dotnet_available,
            dotnet_10_lts_available,
            sdks,
        },
    }
}

/// Renders a [`DoctorReport`] as a clean aligned human-readable status table.
pub fn format_doctor_text(report: &DoctorReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Environment Doctor ===");
    let _ = writeln!(
        out,
        "{:<22} {}",
        "Overall Status:",
        if report.healthy { "READY" } else { "DEGRADED" }
    );
    let _ = writeln!(
        out,
        "{:<22} {} ({} / {} / {})",
        "Host Platform:",
        report.host.target_triple,
        report.host.os,
        report.host.arch,
        report.host.abi
    );
    let _ = writeln!(
        out,
        "{:<22} {} v{} (ref: {}, spec: {})",
        "FORGE Workspace:",
        report.workspace.codename,
        report.workspace.version,
        report.workspace.reference_runtime,
        report.workspace.normative_spec
    );
    let _ = writeln!(out, "{:<22} {}", "License:", report.workspace.license);

    let _ = writeln!(out, "\nToolchains:");
    let _ = writeln!(
        out,
        "  {:<18} [{}] {}",
        "rustc",
        status_tag(report.rust.rustc_version.is_some()),
        report
            .rust
            .rustc_version
            .as_deref()
            .unwrap_or("not found in PATH")
    );
    let _ = writeln!(
        out,
        "  {:<18} [{}] {} (workspace MSRV: {})",
        "cargo",
        status_tag(report.rust.cargo_version.is_some()),
        report
            .rust
            .cargo_version
            .as_deref()
            .unwrap_or("not found in PATH"),
        report.rust.required_msrv
    );
    let _ = writeln!(
        out,
        "  {:<18} [{}] {} SDK(s) detected (.NET 10 LTS: {})",
        "dotnet SDK",
        status_tag(report.dotnet.dotnet_10_lts_available),
        report.dotnet.sdks.len(),
        if report.dotnet.dotnet_10_lts_available {
            "available"
        } else {
            "missing"
        }
    );
    for sdk in &report.dotnet.sdks {
        let _ = writeln!(out, "    - {} [{}]", sdk.version, sdk.path);
    }

    let _ = writeln!(out, "\nExecution Planes:");
    for plane in &report.execution_planes {
        let _ = writeln!(
            out,
            "  {:<18} [{}] {}",
            plane.plane.as_str(),
            status_tag(plane.ready),
            plane.summary
        );
    }

    out
}

const fn status_tag(ok: bool) -> &'static str {
    if ok { "OK" } else { "MISSING" }
}

fn probe_command_stdout(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn probe_command_first_line(program: &str, args: &[&str]) -> Option<String> {
    let stdout = probe_command_stdout(program, args)?;
    stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(ToOwned::to_owned)
}

/// Parses the line-oriented output of `dotnet --list-sdks` into structured [`DotnetSdkEntry`]
/// records.
pub fn parse_dotnet_sdks(stdout: &str) -> Vec<DotnetSdkEntry> {
    let mut entries = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((ver_part, path_part)) = line.split_once('[') {
            let version = ver_part.trim().to_owned();
            let path = path_part.trim().trim_end_matches(']').trim().to_owned();
            if !version.is_empty() {
                entries.push(DotnetSdkEntry { version, path });
            }
        } else if let Some(version) = line.split_whitespace().next() {
            entries.push(DotnetSdkEntry {
                version: version.to_owned(),
                path: String::new(),
            });
        }
    }
    entries
}

/// Returns `true` when `version` represents a `.NET 10` (`10.x`) SDK release.
pub fn is_dotnet_10_version(version: &str) -> bool {
    version.starts_with("10.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dotnet_sdk_listing_and_detects_net10() {
        let sample = "\
8.0.404 [C:\\Program Files\\dotnet\\sdk]
10.0.405 [C:\\Program Files\\dotnet\\sdk]
";
        let sdks = parse_dotnet_sdks(sample);
        assert_eq!(sdks.len(), 2);
        assert_eq!(sdks[0].version, "8.0.404");
        assert_eq!(sdks[0].path, r"C:\Program Files\dotnet\sdk");
        assert_eq!(sdks[1].version, "10.0.405");
        assert!(!is_dotnet_10_version(&sdks[0].version));
        assert!(is_dotnet_10_version(&sdks[1].version));
    }

    #[test]
    fn doctor_report_json_round_trip_and_text_render() -> Result<(), Box<dyn std::error::Error>> {
        let report = run_doctor();
        let json = serde_json::to_string_pretty(&report)?;
        let decoded: DoctorReport = serde_json::from_str(&json)?;
        assert_eq!(decoded, report);

        let text = format_doctor_text(&report);
        assert!(text.contains("FORGE Environment Doctor"));
        assert!(text.contains("License:"));
        assert!(text.contains("PolyForm-Noncommercial-1.0.0"));
        assert!(text.contains("rust_native"));
        assert!(text.contains("forge_clr"));
        Ok(())
    }
}
