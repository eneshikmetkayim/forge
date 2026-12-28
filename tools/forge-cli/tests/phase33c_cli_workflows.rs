//! Phase 33C CLI Workflow Integration Tests covering `forge init`, `forge clean`,
//! `forge new --dry-run` (`cli-tool`/`desktop-app` templates and Windows reserved-name /
//! path-traversal hardening), `forge check` `forge.toml` validation, and RFC 8259 `--json` parity.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_cli::{
    CheckReport, CleanReport, ForgeManifest, InitReport, ManifestProjectKind, RuntimeTier,
    ScaffoldReport, TemplateKind,
};
use serde_json::Value;

static P33C_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = P33C_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "forge_p33c_{tag}_{}_{nanos}_{seq}",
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
        .ok_or("failed to resolve workspace root")?;
    Ok(root.to_path_buf())
}

fn run_forge(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(forge_bin()).args(args).output()?)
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

#[test]
fn cli_init_dry_run_real_write_and_reserved_name_rejection() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("init")?;
    let dry_dir = tmp.path().join("init-dry-project");
    let dry_dir_str = dry_dir.to_string_lossy().into_owned();

    // 1. `--dry-run --json` does NOT touch disk.
    let dry_out = run_forge(&[
        "init",
        "--kind",
        "cli-tool",
        "--name",
        "demo-cli-app",
        "--dir",
        &dry_dir_str,
        "--tier",
        "tier2",
        "--dry-run",
        "--json",
    ])?;
    assert_success("forge init --dry-run --json", &dry_out);
    let dry_report: InitReport = serde_json::from_slice(&dry_out.stdout)?;
    assert!(dry_report.dry_run);
    assert!(!dry_report.written);
    assert!(dry_report.bytes > 0);
    assert_eq!(dry_report.manifest.project.name, "demo-cli-app");
    assert_eq!(
        dry_report.manifest.project.kind,
        ManifestProjectKind::CliTool
    );
    assert_eq!(dry_report.manifest.runtime.tier, RuntimeTier::Tier2);
    assert_eq!(
        dry_report.manifest.packaging.license,
        "PolyForm-Noncommercial-1.0.0"
    );
    assert!(
        !dry_dir.exists(),
        "forge init --dry-run must not create directory or write forge.toml"
    );

    // 2. Real `forge init` writes a round-trippable forge.toml.
    let real_dir = tmp.path().join("init-real-project");
    let real_dir_str = real_dir.to_string_lossy().into_owned();
    let real_out = run_forge(&[
        "init",
        "--kind",
        "desktop-app",
        "--name",
        "forge-studio",
        "--dir",
        &real_dir_str,
        "--json",
    ])?;
    assert_success("forge init --json", &real_out);
    let real_report: InitReport = serde_json::from_slice(&real_out.stdout)?;
    assert!(!real_report.dry_run);
    assert!(real_report.written);
    let manifest_file = real_dir.join("forge.toml");
    assert!(manifest_file.is_file());
    let parsed = ForgeManifest::from_file(&manifest_file)?;
    assert_eq!(parsed, real_report.manifest);

    // 3. Re-running without --force fails cleanly.
    let overwrite_fail = run_forge(&["init", "--name", "forge-studio", "--dir", &real_dir_str])?;
    assert!(!overwrite_fail.status.success());
    assert!(String::from_utf8_lossy(&overwrite_fail.stderr).contains("--force"));

    // 4. Windows reserved names and path traversal rejected case-insensitively.
    for bad_name in [
        "CON", "con", "PRN", "AUX", "NUL", "nul", "COM1", "com1", "com9", "LPT1", "lpt9",
        "../evil", "..\\evil", "a/b", "123bad",
    ] {
        let out = run_forge(&[
            "init",
            "--name",
            bad_name,
            "--dir",
            &dry_dir_str,
            "--dry-run",
        ])?;
        assert!(
            !out.status.success(),
            "expected `forge init --name {bad_name}` to be rejected"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("FORGE-TOOL-"),
            "expected structured tooling error for `{bad_name}`"
        );
    }

    Ok(())
}

#[test]
fn cli_new_dry_run_all_templates_and_hardened_name_validation() -> Result<(), Box<dyn Error>> {
    let repo_root = workspace_root()?;
    let repo_root_str = repo_root.to_string_lossy().into_owned();
    let tmp = TempDir::new("new_dry_run")?;

    // 1. `--dry-run --json` across all 6 templates (never touches disk).
    for kind in TemplateKind::all() {
        let template_id = kind.as_str();
        let target_dir = tmp.path().join(format!("dry-{template_id}"));
        let target_str = target_dir.to_string_lossy().into_owned();
        let out = run_forge(&[
            "new",
            template_id,
            &target_str,
            "--forge-root",
            &repo_root_str,
            "--dry-run",
            "--json",
        ])?;
        assert_success(&format!("forge new {template_id} --dry-run --json"), &out);

        let report: ScaffoldReport = serde_json::from_slice(&out.stdout)?;
        assert!(report.dry_run);
        assert_eq!(report.template, template_id);
        assert_eq!(report.created_files.len(), 0);
        assert!(report.planned_files.len() >= 2);
        assert!(report.total_bytes > 0);
        assert!(
            !target_dir.exists(),
            "`forge new {template_id} --dry-run` must not create target directory"
        );
    }

    // 2. Hardened Windows reserved device name & path-traversal rejection in `--name` and `<output-dir>`.
    let safe_dir = tmp.path().join("safe-out");
    let safe_dir_str = safe_dir.to_string_lossy().into_owned();
    for bad_name in ["CON", "NUL", "com1", "LPT9", "../evil", "a/b", "123-bad"] {
        let out_name = run_forge(&[
            "new",
            "cli-tool",
            &safe_dir_str,
            "--name",
            bad_name,
            "--forge-root",
            &repo_root_str,
            "--dry-run",
        ])?;
        assert!(
            !out_name.status.success(),
            "expected `forge new --name {bad_name}` to be rejected"
        );
    }

    for bad_rel_dir in [
        "CON", "NUL", "com1", "LPT9", "../evil", "sub/CON", "123-bad",
    ] {
        let bad_dir = tmp.path().join(bad_rel_dir);
        let bad_dir_str = bad_dir.to_string_lossy().into_owned();
        let out_dir = run_forge(&[
            "new",
            "cli-tool",
            &bad_dir_str,
            "--forge-root",
            &repo_root_str,
            "--dry-run",
        ])?;
        assert!(
            !out_dir.status.success(),
            "expected `forge new <template> {bad_rel_dir}` to be rejected"
        );
    }

    // 3. Offline cargo check for new `cli-tool` and `desktop-app` templates.
    let shared_target = tmp.path().join("shared-target");
    for template_id in ["cli-tool", "desktop-app"] {
        let proj_dir = tmp.path().join(format!("real-{template_id}"));
        let proj_str = proj_dir.to_string_lossy().into_owned();
        let out = run_forge(&[
            "new",
            template_id,
            &proj_str,
            "--forge-root",
            &repo_root_str,
            "--json",
        ])?;
        assert_success(&format!("forge new {template_id}"), &out);
        let report: ScaffoldReport = serde_json::from_slice(&out.stdout)?;
        assert!(!report.dry_run);
        assert!(proj_dir.join("forge.toml").is_file());
        let parsed = ForgeManifest::from_file(&proj_dir.join("forge.toml"))?;
        assert_eq!(parsed.project.name, report.project_name);

        fs::copy(repo_root.join("Cargo.lock"), proj_dir.join("Cargo.lock"))?;
        let check_out = Command::new("cargo")
            .args(["check", "--offline", "--manifest-path"])
            .arg(proj_dir.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&shared_target)
            .env_remove("CARGO_TARGET_DIR")
            .output()?;
        assert_success(
            &format!("cargo check --offline ({template_id})"),
            &check_out,
        );
    }

    Ok(())
}

#[test]
fn cli_clean_dry_run_real_cleanup_and_containment_guard() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("clean")?;
    let work = tmp.path().join("workspace");
    fs::create_dir_all(work.join("dist"))?;
    fs::create_dir_all(work.join("staging"))?;
    fs::create_dir_all(work.join(".forge-cache"))?;
    fs::create_dir_all(work.join("target"))?;
    fs::create_dir_all(work.join("src"))?;

    fs::write(work.join("dist").join("bundle.zip"), vec![b'a'; 120])?;
    fs::write(work.join("staging").join("stage.bin"), vec![b'b'; 80])?;
    fs::write(work.join(".forge-cache").join("cache.dat"), vec![b'c'; 40])?;
    fs::write(work.join("target").join("app.exe"), vec![b'd'; 300])?;
    fs::write(work.join("src").join("main.rs"), "fn main() {}\n")?;

    let work_str = work.to_string_lossy().into_owned();

    // 1. `--dry-run --json` reports all 4 dirs and 540 bytes without deleting anything.
    let dry_out = run_forge(&["clean", "--dir", &work_str, "--dry-run", "--json"])?;
    assert_success("forge clean --dry-run --json", &dry_out);
    let dry: CleanReport = serde_json::from_slice(&dry_out.stdout)?;
    assert!(dry.dry_run);
    assert_eq!(dry.removed_paths.len(), 0);
    assert_eq!(dry.planned_paths.len(), 4);
    assert_eq!(dry.reclaimed_bytes, 540);
    assert_eq!(dry.files_removed, 4);
    assert!(work.join("dist").is_dir());
    assert!(work.join("target").is_dir());

    // 2. `--staged-only --json` deletes dist, staging, .forge-cache and preserves target & src.
    let staged_out = run_forge(&["clean", "--dir", &work_str, "--staged-only", "--json"])?;
    assert_success("forge clean --staged-only --json", &staged_out);
    let staged: CleanReport = serde_json::from_slice(&staged_out.stdout)?;
    assert!(!staged.dry_run);
    assert!(staged.staged_only);
    assert_eq!(staged.removed_paths.len(), 3);
    assert_eq!(staged.reclaimed_bytes, 240);
    assert!(!work.join("dist").exists());
    assert!(!work.join("staging").exists());
    assert!(!work.join(".forge-cache").exists());
    assert!(work.join("target").is_dir());
    assert!(work.join("src").join("main.rs").is_file());

    // 3. Full clean removes remaining `target` and preserves `src`.
    let full_out = run_forge(&["clean", "--dir", &work_str, "--json"])?;
    assert_success("forge clean --json", &full_out);
    let full: CleanReport = serde_json::from_slice(&full_out.stdout)?;
    assert_eq!(full.removed_paths.len(), 1);
    assert_eq!(full.reclaimed_bytes, 300);
    assert!(!work.join("target").exists());
    assert!(work.join("src").join("main.rs").is_file());

    // 4. Containment guard: NTFS directory junction at `<work>/dist` pointing outside `<work>`
    //    MUST be rejected without touching the outside target!
    let outside = tmp.path().join("outside-secret");
    fs::create_dir_all(&outside)?;
    let secret_file = outside.join("keep-me.txt");
    fs::write(&secret_file, "do not delete")?;

    let junction_path = work.join("dist");
    let mklink_out = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction_path)
        .arg(&outside)
        .output()?;
    assert_success("mklink /J for containment test", &mklink_out);

    let escaped_clean = run_forge(&["clean", "--dir", &work_str, "--json"])?;
    assert!(
        !escaped_clean.status.success(),
        "forge clean MUST reject NTFS directory junction escaping --dir"
    );
    let stderr_str = String::from_utf8_lossy(&escaped_clean.stderr);
    assert!(
        stderr_str.contains("FORGE-TOOL-781")
            || stderr_str.contains("symlink or directory junction"),
        "expected containment error in stderr, got: {stderr_str}"
    );
    assert!(
        secret_file.is_file(),
        "outside target file MUST remain untouched after containment rejection"
    );

    // Clean up junction safely via `rmdir` (removes reparse point only, not target).
    let _ = Command::new("cmd")
        .args(["/C", "rmdir"])
        .arg(&junction_path)
        .output();

    Ok(())
}

#[test]
fn cli_check_validates_valid_and_malformed_forge_toml_with_line_numbers()
-> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new("check_manifest")?;
    let proj = tmp.path().join("manifest-proj");
    let proj_str = proj.to_string_lossy().into_owned();

    // 1. Initialize valid `forge.toml` and verify `forge check --json` passes.
    let init_out = run_forge(&[
        "init",
        "--kind",
        "native-service",
        "--name",
        "check-demo",
        "--dir",
        &proj_str,
    ])?;
    assert_success("forge init for check", &init_out);

    let ok_check = run_forge(&["check", "--path", &proj_str, "--json"])?;
    assert_success("forge check valid forge.toml --json", &ok_check);
    let ok_report: CheckReport = serde_json::from_slice(&ok_check.stdout)?;
    assert!(ok_report.success);
    assert_eq!(ok_report.exit_code, 0);
    assert_eq!(ok_report.manifest_errors.len(), 0);
    assert!(
        ok_report
            .steps
            .iter()
            .any(|s| s.name == "forge-manifest" && s.success)
    );

    // 2. Corrupt `forge.toml` on known lines and verify structured line-numbered errors.
    fs::write(
        proj.join("forge.toml"),
        "[project]\nname = \"NUL\"\nversion = \"not-semver\"\nkind = \"unknown-kind\"\n\n[runtime]\ntier = \"tier99\"\n\n[packaging]\nlicense = \"\"\n",
    )?;
    let bad_check = run_forge(&["check", "--path", &proj_str, "--json"])?;
    assert!(
        !bad_check.status.success(),
        "expected non-zero exit code for malformed forge.toml"
    );
    let bad_report: CheckReport = serde_json::from_slice(&bad_check.stdout)?;
    assert!(!bad_report.success);
    assert_eq!(bad_report.exit_code, 1);
    assert!(
        bad_report.manifest_errors.iter().any(|e| e.line == 2),
        "expected line 2 error for reserved name: {:?}",
        bad_report.manifest_errors
    );
    assert!(
        bad_report.manifest_errors.iter().any(|e| e.line == 3),
        "expected line 3 error for bad semver: {:?}",
        bad_report.manifest_errors
    );
    assert!(
        bad_report.manifest_errors.iter().any(|e| e.line == 4),
        "expected line 4 error for invalid kind: {:?}",
        bad_report.manifest_errors
    );
    assert!(
        bad_report.manifest_errors.iter().any(|e| e.line == 7),
        "expected line 7 error for invalid tier: {:?}",
        bad_report.manifest_errors
    );
    assert!(
        bad_report.manifest_errors.iter().any(|e| e.line == 10),
        "expected line 10 error for empty license: {:?}",
        bad_report.manifest_errors
    );

    Ok(())
}

fn assert_json_command_parity(
    label: &str,
    args: &[&str],
    expected_keys: &[&str],
) -> Result<(), Box<dyn Error>> {
    let out1 = run_forge(args)?;
    assert_success(&format!("forge {label} --json (1)"), &out1);
    let out2 = run_forge(args)?;
    assert_success(&format!("forge {label} --json (2)"), &out2);

    let val1: Value = serde_json::from_slice(&out1.stdout)?;
    let val2: Value = serde_json::from_slice(&out2.stdout)?;
    let obj1 = val1
        .as_object()
        .ok_or_else(|| format!("expected JSON object for `forge {label} --json`"))?;
    let obj2 = val2
        .as_object()
        .ok_or_else(|| format!("expected JSON object for `forge {label} --json`"))?;

    for key in expected_keys {
        assert!(
            obj1.contains_key(*key),
            "`forge {label} --json` missing required key `{key}`"
        );
    }
    let keys1: Vec<&String> = obj1.keys().collect();
    let keys2: Vec<&String> = obj2.keys().collect();
    assert_eq!(
        keys1, keys2,
        "`forge {label} --json` key order must be deterministic across runs"
    );
    Ok(())
}

#[test]
fn cli_json_tooling_parity_is_valid_rfc8259_and_deterministic() -> Result<(), Box<dyn Error>> {
    let repo_root = workspace_root()?;
    let repo_root_str = repo_root.to_string_lossy().into_owned();
    let tmp = TempDir::new("json_parity")?;
    let init_dir = tmp.path().join("json-init");
    let init_dir_str = init_dir.to_string_lossy().into_owned();
    let check_dir = tmp.path().join("json-check");
    fs::create_dir_all(&check_dir)?;
    let check_manifest = ForgeManifest::new(
        "parity-check",
        ManifestProjectKind::CliTool,
        RuntimeTier::Tier0,
    )?;
    fs::write(
        check_dir.join("forge.toml"),
        check_manifest.to_toml_string(),
    )?;
    let check_dir_str = check_dir.to_string_lossy().into_owned();
    let clean_dir = tmp.path().join("json-clean");
    fs::create_dir_all(clean_dir.join("dist"))?;
    fs::write(clean_dir.join("dist").join("a.bin"), b"hello")?;
    let clean_dir_str = clean_dir.to_string_lossy().into_owned();

    assert_json_command_parity(
        "info",
        &["info", "--path", &repo_root_str, "--json"],
        &[
            "codename",
            "license",
            "total_crates",
            "layer_counts",
            "subcommands",
        ],
    )?;
    assert_json_command_parity(
        "doctor",
        &["doctor", "--json"],
        &[
            "healthy",
            "host",
            "workspace",
            "execution_planes",
            "rust",
            "dotnet",
        ],
    )?;
    assert_json_command_parity(
        "compat",
        &["compat", "--json"],
        &[
            "codename",
            "reference_runtime",
            "tiers",
            "unsupported_areas",
        ],
    )?;
    assert_json_command_parity(
        "audit",
        &["audit", "--path", &repo_root_str, "--json"],
        &["workspace_root", "passed", "exit_code", "checks"],
    )?;
    assert_json_command_parity(
        "init",
        &[
            "init",
            "--name",
            "parity-app",
            "--dir",
            &init_dir_str,
            "--dry-run",
            "--json",
        ],
        &["dry_run", "written", "manifest_path", "bytes", "manifest"],
    )?;
    assert_json_command_parity(
        "clean",
        &["clean", "--dir", &clean_dir_str, "--dry-run", "--json"],
        &[
            "dry_run",
            "root_dir",
            "planned_paths",
            "reclaimed_bytes",
            "entries",
        ],
    )?;
    assert_json_command_parity(
        "check",
        &["check", "--path", &check_dir_str, "--json"],
        &[
            "project_kind",
            "execution_plane",
            "success",
            "exit_code",
            "steps",
        ],
    )?;

    Ok(())
}
