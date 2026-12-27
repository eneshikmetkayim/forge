//! Deterministic architectural and licensing compliance audit (`forge audit`).
//!
//! Verifies FORGE workspace invariants without introducing any additional crate
//! dependencies:
//!
//! 1. Root `LICENSE` exists and contains the `PolyForm` Noncommercial 1.0.0 URL,
//!    license identifier, and exact `Required Notice:` line.
//! 2. Root `THIRD_PARTY_NOTICES.txt` exists and is non-empty.
//! 3. `cargo metadata --format-version 1 --no-deps` succeeds and reports all
//!    workspace crates.
//! 4. Every workspace crate declares `license == "PolyForm-Noncommercial-1.0.0"`.
//! 5. Direct `windows` and `windows-core` dependencies exist ONLY in
//!    `forge-win32` (ADR-004 / Rule 4 Windows isolation).
//! 6. Zero `runtime/*` crates depend on `desktop/*` crates (strict two-plane
//!    isolation).

use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::cli::AuditCliOptions;

/// Required SPDX license expression across all FORGE workspace crates.
pub const EXPECTED_WORKSPACE_LICENSE: &str = "PolyForm-Noncommercial-1.0.0";

/// Required `PolyForm` Noncommercial 1.0.0 URL inside the root `LICENSE` file.
pub const EXPECTED_LICENSE_URL: &str = "https://polyformproject.org/licenses/noncommercial/1.0.0";

/// Required copyright notice line inside the root `LICENSE` file.
pub const EXPECTED_REQUIRED_NOTICE: &str = "Required Notice: Copyright (c) 2026 Enes Hikmet Kayım (https://github.com/eneshikmetkayim/forge)";

/// Outcome of a single architectural or compliance check in [`AuditReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheck {
    /// Stable machine-readable check identifier.
    pub name: String,
    /// Whether the invariant passed.
    pub passed: bool,
    /// Human-readable one-line summary of the check outcome.
    pub summary: String,
    /// Detailed list of violations when `passed` is `false`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<String>,
}

/// Structured machine-readable output of `forge audit [--path <dir>] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Workspace directory that was audited.
    pub workspace_root: String,
    /// Whether every compliance and architectural invariant passed.
    pub passed: bool,
    /// Exit code (`0` when `passed == true`, `1` otherwise).
    pub exit_code: i32,
    /// Number of workspace member crates reported by `cargo metadata`.
    pub workspace_crate_count: usize,
    /// Count of distinct normal internal workspace dependency edges `(from, to)`.
    pub normal_internal_edges: usize,
    /// Count of distinct dev-only internal workspace dependency edges `(from, to)`
    /// that are not also normal dependencies.
    pub dev_only_internal_edges: usize,
    /// Ordered list of individual audit check outcomes.
    pub checks: Vec<AuditCheck>,
}

#[derive(Debug, Deserialize)]
struct CargoMetadata {
    workspace_root: String,
    #[serde(default)]
    workspace_members: Vec<String>,
    packages: Vec<CargoPackage>,
}

#[derive(Debug, Deserialize)]
struct CargoPackage {
    id: String,
    name: String,
    license: Option<String>,
    manifest_path: String,
    #[serde(default)]
    dependencies: Vec<CargoDependency>,
}

#[derive(Debug, Deserialize)]
struct CargoDependency {
    name: String,
    kind: Option<String>,
}

/// Resolves the target workspace directory for `forge audit` or `forge info`.
///
/// When `explicit_path` is `Some`, that directory is validated and returned
/// directly without walking upward. When `None`, this function walks upward
/// from the current working directory looking for a root `Cargo.toml` declaring
/// `[workspace]`, falling back to the current working directory.
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if the directory does not exist, is not
/// a directory, or the current working directory cannot be determined.
pub fn resolve_workspace_dir(explicit_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = explicit_path {
        if !dir.exists() {
            return Err(
                ForgeError::tooling(790, "workspace directory does not exist")
                    .with_context(dir.display().to_string()),
            );
        }
        if !dir.is_dir() {
            return Err(
                ForgeError::tooling(791, "workspace path must be a directory")
                    .with_context(dir.display().to_string()),
            );
        }
        return Ok(fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()));
    }

    let cwd = std::env::current_dir().map_err(|err| {
        ForgeError::tooling(792, "failed to determine current working directory").with_source(err)
    })?;

    if let Some(found) = find_cargo_workspace_root_from(&cwd) {
        return Ok(found);
    }

    Ok(cwd)
}

/// Walks upward from `start` to locate a directory whose `Cargo.toml` declares
/// `[workspace]`.
pub fn find_cargo_workspace_root_from(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    while let Some(dir) = current {
        let manifest = dir.join("Cargo.toml");
        if manifest.is_file()
            && let Ok(content) = fs::read_to_string(&manifest)
            && content.lines().any(|line| line.trim() == "[workspace]")
        {
            return Some(fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()));
        }
        current = dir.parent();
    }
    None
}

/// Runs `forge audit` according to `options` and returns an [`AuditReport`].
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if the requested directory does not
/// exist or is not a directory.
pub fn run_audit(options: &AuditCliOptions) -> Result<AuditReport> {
    let root = resolve_workspace_dir(options.path.as_deref())?;
    Ok(audit_workspace(&root))
}

/// Executes all deterministic compliance and architectural checks against
/// `workspace_root`.
pub fn audit_workspace(workspace_root: &Path) -> AuditReport {
    let mut checks = Vec::with_capacity(6);
    checks.push(check_license_file(workspace_root));
    checks.push(check_third_party_notices(workspace_root));

    let (metadata_check, metadata_opt) = load_cargo_metadata(workspace_root);
    checks.push(metadata_check);

    let (workspace_crate_count, normal_internal_edges, dev_only_internal_edges) =
        if let Some(meta) = metadata_opt {
            let summary = analyze_metadata(&meta, &mut checks);
            (
                summary.workspace_crate_count,
                summary.normal_internal_edges,
                summary.dev_only_internal_edges,
            )
        } else {
            checks.push(AuditCheck {
                name: String::from("workspace_crate_licenses"),
                passed: false,
                summary: String::from("skipped: cargo metadata failed"),
                violations: vec![String::from(
                    "unable to inspect workspace crate licenses without cargo metadata",
                )],
            });
            checks.push(AuditCheck {
                name: String::from("windows_isolation"),
                passed: false,
                summary: String::from("skipped: cargo metadata failed"),
                violations: vec![String::from(
                    "unable to inspect windows/windows-core dependencies without cargo metadata",
                )],
            });
            checks.push(AuditCheck {
                name: String::from("runtime_desktop_isolation"),
                passed: false,
                summary: String::from("skipped: cargo metadata failed"),
                violations: vec![String::from(
                    "unable to inspect runtime/desktop dependency edges without cargo metadata",
                )],
            });
            (0, 0, 0)
        };

    let passed = checks.iter().all(|check| check.passed);
    let exit_code = i32::from(!passed);

    AuditReport {
        workspace_root: workspace_root.display().to_string(),
        passed,
        exit_code,
        workspace_crate_count,
        normal_internal_edges,
        dev_only_internal_edges,
        checks,
    }
}

fn check_license_file(workspace_root: &Path) -> AuditCheck {
    let license_path = workspace_root.join("LICENSE");
    let Ok(content) = fs::read_to_string(&license_path) else {
        return AuditCheck {
            name: String::from("license_file"),
            passed: false,
            summary: String::from("root LICENSE file is missing or unreadable"),
            violations: vec![format!("missing file: {}", license_path.display())],
        };
    };

    let mut violations = Vec::new();
    let has_polyform_id = content.contains(EXPECTED_WORKSPACE_LICENSE)
        || content.contains("PolyForm Noncommercial License 1.0.0");
    if !has_polyform_id {
        violations.push(String::from(
            "LICENSE does not mention PolyForm Noncommercial License 1.0.0 / PolyForm-Noncommercial-1.0.0",
        ));
    }
    if !content.contains(EXPECTED_LICENSE_URL) {
        violations.push(format!(
            "LICENSE is missing canonical URL '{EXPECTED_LICENSE_URL}'"
        ));
    }
    if !content.contains(EXPECTED_REQUIRED_NOTICE) {
        violations.push(format!(
            "LICENSE is missing exact notice '{EXPECTED_REQUIRED_NOTICE}'"
        ));
    }

    let passed = violations.is_empty();
    let summary = if passed {
        String::from("LICENSE verified (PolyForm Noncommercial 1.0.0 + Required Notice)")
    } else {
        format!(
            "LICENSE verification failed ({} violation(s))",
            violations.len()
        )
    };

    AuditCheck {
        name: String::from("license_file"),
        passed,
        summary,
        violations,
    }
}

fn check_third_party_notices(workspace_root: &Path) -> AuditCheck {
    let notices_path = workspace_root.join("THIRD_PARTY_NOTICES.txt");
    let Ok(content) = fs::read_to_string(&notices_path) else {
        return AuditCheck {
            name: String::from("third_party_notices"),
            passed: false,
            summary: String::from("THIRD_PARTY_NOTICES.txt is missing or unreadable"),
            violations: vec![format!("missing file: {}", notices_path.display())],
        };
    };

    if content.trim().is_empty() {
        return AuditCheck {
            name: String::from("third_party_notices"),
            passed: false,
            summary: String::from("THIRD_PARTY_NOTICES.txt is empty"),
            violations: vec![format!("empty file: {}", notices_path.display())],
        };
    }

    AuditCheck {
        name: String::from("third_party_notices"),
        passed: true,
        summary: format!("THIRD_PARTY_NOTICES.txt present ({} bytes)", content.len()),
        violations: Vec::new(),
    }
}

fn load_cargo_metadata(workspace_root: &Path) -> (AuditCheck, Option<CargoMetadata>) {
    let manifest_path = workspace_root.join("Cargo.toml");
    if !manifest_path.is_file() {
        return (
            AuditCheck {
                name: String::from("cargo_metadata"),
                passed: false,
                summary: String::from("workspace Cargo.toml not found"),
                violations: vec![format!("missing file: {}", manifest_path.display())],
            },
            None,
        );
    }

    let output = match Command::new("cargo")
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--manifest-path",
        ])
        .arg(&manifest_path)
        .current_dir(workspace_root)
        .output()
    {
        Ok(out) => out,
        Err(err) => {
            return (
                AuditCheck {
                    name: String::from("cargo_metadata"),
                    passed: false,
                    summary: String::from("failed to invoke `cargo metadata`"),
                    violations: vec![err.to_string()],
                },
                None,
            );
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return (
            AuditCheck {
                name: String::from("cargo_metadata"),
                passed: false,
                summary: format!(
                    "`cargo metadata` exited with status {:?}",
                    output.status.code()
                ),
                violations: if stderr.is_empty() {
                    vec![String::from("cargo metadata failed without stderr output")]
                } else {
                    vec![stderr]
                },
            },
            None,
        );
    }

    match serde_json::from_slice::<CargoMetadata>(&output.stdout) {
        Ok(meta) => {
            let member_count = workspace_packages(&meta).len();
            if member_count == 0 {
                (
                    AuditCheck {
                        name: String::from("cargo_metadata"),
                        passed: false,
                        summary: String::from("cargo metadata returned zero workspace crates"),
                        violations: vec![String::from("no workspace crates found")],
                    },
                    None,
                )
            } else {
                (
                    AuditCheck {
                        name: String::from("cargo_metadata"),
                        passed: true,
                        summary: format!(
                            "cargo metadata resolved {member_count} workspace crate(s)"
                        ),
                        violations: Vec::new(),
                    },
                    Some(meta),
                )
            }
        }
        Err(err) => (
            AuditCheck {
                name: String::from("cargo_metadata"),
                passed: false,
                summary: String::from("failed to parse `cargo metadata` JSON"),
                violations: vec![err.to_string()],
            },
            None,
        ),
    }
}

fn workspace_packages(meta: &CargoMetadata) -> Vec<&CargoPackage> {
    if meta.workspace_members.is_empty() {
        return meta.packages.iter().collect();
    }
    let member_ids: BTreeSet<&str> = meta.workspace_members.iter().map(String::as_str).collect();
    meta.packages
        .iter()
        .filter(|pkg| member_ids.contains(pkg.id.as_str()))
        .collect()
}

struct GraphStats {
    workspace_crate_count: usize,
    normal_internal_edges: usize,
    dev_only_internal_edges: usize,
}

fn analyze_metadata(meta: &CargoMetadata, checks: &mut Vec<AuditCheck>) -> GraphStats {
    let packages = workspace_packages(meta);
    let workspace_names: BTreeSet<&str> = packages.iter().map(|p| p.name.as_str()).collect();
    let crate_layers: BTreeMap<&str, String> = packages
        .iter()
        .map(|p| {
            (
                p.name.as_str(),
                classify_package_layer(&meta.workspace_root, &p.manifest_path),
            )
        })
        .collect();

    let mut license_violations = Vec::new();
    let mut windows_violations = Vec::new();
    let mut runtime_desktop_violations = Vec::new();
    let mut normal_edges: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut dev_edges: BTreeSet<(&str, &str)> = BTreeSet::new();

    for pkg in &packages {
        if pkg.license.as_deref() != Some(EXPECTED_WORKSPACE_LICENSE) {
            license_violations.push(format!(
                "crate '{}' declares license {:?} (expected {:?})",
                pkg.name,
                pkg.license.as_deref().unwrap_or("<none>"),
                EXPECTED_WORKSPACE_LICENSE
            ));
        }

        let src_layer = crate_layers
            .get(pkg.name.as_str())
            .map_or("root", String::as_str);

        for dep in &pkg.dependencies {
            if (dep.name == "windows" || dep.name == "windows-core") && pkg.name != "forge-win32" {
                windows_violations.push(format!(
                    "crate '{}' directly depends on '{}' (only 'forge-win32' may depend on windows/windows-core)",
                    pkg.name, dep.name
                ));
            }

            if workspace_names.contains(dep.name.as_str()) {
                match dep.kind.as_deref() {
                    None => {
                        normal_edges.insert((pkg.name.as_str(), dep.name.as_str()));
                    }
                    Some("dev") => {
                        dev_edges.insert((pkg.name.as_str(), dep.name.as_str()));
                    }
                    Some(_) => {}
                }

                if src_layer == "runtime"
                    && crate_layers
                        .get(dep.name.as_str())
                        .is_some_and(|layer| layer == "desktop")
                {
                    runtime_desktop_violations.push(format!(
                        "runtime crate '{}' depends on desktop crate '{}'",
                        pkg.name, dep.name
                    ));
                }
            }
        }
    }

    license_violations.sort();
    windows_violations.sort();
    windows_violations.dedup();
    runtime_desktop_violations.sort();
    runtime_desktop_violations.dedup();

    let dev_only_count = dev_edges.difference(&normal_edges).count();

    checks.push(AuditCheck {
        name: String::from("workspace_crate_licenses"),
        passed: license_violations.is_empty(),
        summary: if license_violations.is_empty() {
            format!(
                "all {} workspace crate(s) declare license '{}'",
                packages.len(),
                EXPECTED_WORKSPACE_LICENSE
            )
        } else {
            format!(
                "{} crate(s) do not declare license '{}'",
                license_violations.len(),
                EXPECTED_WORKSPACE_LICENSE
            )
        },
        violations: license_violations,
    });

    checks.push(AuditCheck {
        name: String::from("windows_isolation"),
        passed: windows_violations.is_empty(),
        summary: if windows_violations.is_empty() {
            String::from("windows/windows-core direct dependencies isolated to forge-win32")
        } else {
            format!(
                "{} direct windows/windows-core isolation violation(s)",
                windows_violations.len()
            )
        },
        violations: windows_violations,
    });

    checks.push(AuditCheck {
        name: String::from("runtime_desktop_isolation"),
        passed: runtime_desktop_violations.is_empty(),
        summary: if runtime_desktop_violations.is_empty() {
            String::from("zero runtime/* -> desktop/* dependency edges")
        } else {
            format!(
                "{} runtime/* -> desktop/* coupling violation(s)",
                runtime_desktop_violations.len()
            )
        },
        violations: runtime_desktop_violations,
    });

    GraphStats {
        workspace_crate_count: packages.len(),
        normal_internal_edges: normal_edges.len(),
        dev_only_internal_edges: dev_only_count,
    }
}

pub(crate) fn classify_package_layer(workspace_root: &str, manifest_path: &str) -> String {
    let norm_root = normalize_path_for_prefix(workspace_root);
    let norm_manifest = normalize_path_for_prefix(manifest_path);

    let root_with_slash = format!("{norm_root}/");
    let rel = if cfg!(windows) {
        let lower_root = root_with_slash.to_ascii_lowercase();
        let lower_manifest = norm_manifest.to_ascii_lowercase();
        if lower_manifest.starts_with(&lower_root) {
            &norm_manifest[root_with_slash.len()..]
        } else {
            norm_manifest.as_str()
        }
    } else {
        norm_manifest
            .strip_prefix(&root_with_slash)
            .unwrap_or(norm_manifest.as_str())
    };

    match rel.split('/').next() {
        Some(first) if !first.is_empty() && !first.eq_ignore_ascii_case("Cargo.toml") => {
            first.to_owned()
        }
        _ => String::from("root"),
    }
}

fn normalize_path_for_prefix(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let stripped = replaced.strip_prefix("//?/").unwrap_or(&replaced);
    stripped.trim_end_matches('/').to_owned()
}

/// Formats an [`AuditReport`] for human-readable terminal output.
pub fn format_audit_text(report: &AuditReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Workspace Audit ===");
    let _ = writeln!(out, "{:<26} {}", "Workspace:", report.workspace_root);
    let _ = writeln!(
        out,
        "{:<26} {} (exit code {})",
        "Overall Status:",
        if report.passed { "PASSED" } else { "FAILED" },
        report.exit_code
    );
    let _ = writeln!(
        out,
        "{:<26} {}",
        "Workspace Crates:", report.workspace_crate_count
    );
    let _ = writeln!(
        out,
        "{:<26} {}",
        "Normal Internal Edges:", report.normal_internal_edges
    );
    let _ = writeln!(
        out,
        "{:<26} {}",
        "Dev-Only Internal Edges:", report.dev_only_internal_edges
    );
    let _ = writeln!(out, "\nChecks:");
    for check in &report.checks {
        let _ = writeln!(
            out,
            "  [{:<4}] {:<28} {}",
            if check.passed { "PASS" } else { "FAIL" },
            check.name,
            check.summary
        );
        for violation in &check.violations {
            let _ = writeln!(out, "         - {violation}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static AUDIT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_audit_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = AUDIT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "forge_audit_unit_{label}_{}_{nanos}_{seq}",
            std::process::id()
        ))
    }

    #[test]
    fn audits_real_forge_workspace_cleanly() -> Result<()> {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| ForgeError::tooling(793, "missing workspace root"))?;

        let report = audit_workspace(root);
        assert!(report.passed, "expected audit to pass: {report:?}");
        assert_eq!(report.exit_code, 0);
        assert!(report.workspace_crate_count >= 40);
        assert!(report.normal_internal_edges > 0);
        assert!(report.checks.iter().all(|c| c.passed));

        let text = format_audit_text(&report);
        assert!(text.contains("FORGE Workspace Audit"));
        assert!(text.contains("PASSED"));
        Ok(())
    }

    #[test]
    fn catches_missing_license_notices_and_bad_crate_invariants() -> Result<()> {
        let dir = temp_audit_dir("bad_workspace");
        let rt_src = dir.join("runtime").join("bad-rt").join("src");
        let desk_src = dir.join("desktop").join("bad-desk").join("src");
        fs::create_dir_all(&rt_src).map_err(|err| {
            ForgeError::tooling(794, "failed to create temp runtime dir").with_source(err)
        })?;
        fs::create_dir_all(&desk_src).map_err(|err| {
            ForgeError::tooling(794, "failed to create temp desktop dir").with_source(err)
        })?;

        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"runtime/bad-rt\", \"desktop/bad-desk\"]\n",
        )
        .map_err(|err| ForgeError::tooling(794, "write workspace Cargo.toml").with_source(err))?;

        fs::write(
            dir.join("runtime").join("bad-rt").join("Cargo.toml"),
            "[package]\nname = \"bad-rt\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n\n[dependencies]\nbad-desk = { path = \"../../desktop/bad-desk\" }\nwindows = \"0.101\"\n",
        )
        .map_err(|err| ForgeError::tooling(794, "write bad-rt Cargo.toml").with_source(err))?;
        fs::write(rt_src.join("lib.rs"), "")
            .map_err(|err| ForgeError::tooling(794, "write bad-rt lib.rs").with_source(err))?;

        fs::write(
            dir.join("desktop").join("bad-desk").join("Cargo.toml"),
            "[package]\nname = \"bad-desk\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"PolyForm-Noncommercial-1.0.0\"\n",
        )
        .map_err(|err| ForgeError::tooling(794, "write bad-desk Cargo.toml").with_source(err))?;
        fs::write(desk_src.join("lib.rs"), "")
            .map_err(|err| ForgeError::tooling(794, "write bad-desk lib.rs").with_source(err))?;

        let report = audit_workspace(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert!(!report.passed);
        assert_eq!(report.exit_code, 1);
        assert_eq!(report.workspace_crate_count, 2);
        assert_eq!(report.normal_internal_edges, 1);
        assert_eq!(report.dev_only_internal_edges, 0);

        let by_name: BTreeMap<&str, &AuditCheck> =
            report.checks.iter().map(|c| (c.name.as_str(), c)).collect();
        assert!(!by_name["license_file"].passed);
        assert!(!by_name["third_party_notices"].passed);
        assert!(by_name["cargo_metadata"].passed);
        assert!(!by_name["workspace_crate_licenses"].passed);
        assert!(!by_name["windows_isolation"].passed);
        assert!(!by_name["runtime_desktop_isolation"].passed);
        Ok(())
    }
}
