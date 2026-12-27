//! Phase 27B integration tests for `forge-pack`:
//! 1. Pure-safe deterministic SPDX 2.3 SBOM generation against the real FORGE workspace
//!    (`Cargo.lock` v4, `LICENSE`, `THIRD_PARTY_NOTICES.txt`), verifying `PolyForm-Noncommercial-1.0.0`,
//!    `>= 100` resolved packages, `DESCRIBES`/`DEPENDS_ON` relationships, and exact byte-for-byte
//!    reproducibility.
//! 2. CLI `forge-pack sbom` writing `--out <temp>/sbom.spdx.json` and parsing cleanly.
//! 3. `forge-pack stage --with-sbom` producing `LICENSE`, `THIRD_PARTY_NOTICES.txt`,
//!    `sbom.spdx.json`, and `SHA256SUMS.txt`, passing `verify` cleanly, and rejecting single-byte
//!    tampering, truncation, or missing files deterministically.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_pack::{
    DEFAULT_DETERMINISTIC_TIMESTAMP, ERR_PACK_INVALID_ARGUMENT, ERR_PACK_VERIFICATION_FAILED,
    POLYFORM_SPDX_ID, SPDX_DATA_LICENSE, SPDX_DOCUMENT_ID, SPDX_NOASSERTION, SPDX_VERSION,
    SbomOptions, SpdxDocument, StageReleaseReport, VerifyStagedBundleReport, generate_spdx_sbom,
    generate_spdx_sbom_json, parse_cargo_lock, render_spdx_sbom_json, verify_portable_bundle,
    verify_staged_bundle,
};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

/// RAII temporary directory guard that deletes its temp directory on [`Drop`].
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> std::io::Result<Self> {
        let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("forge-pack-p27b-{prefix}-{pid}-{seq}"));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path)?;
        Ok(Self { path })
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

fn forge_pack_bin() -> &'static str {
    env!("CARGO_BIN_EXE_forge-pack")
}

fn workspace_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("could not resolve FORGE workspace root from CARGO_MANIFEST_DIR")?;
    Ok(root.to_path_buf())
}

#[test]
fn spdx_sbom_real_workspace_structure_licensing_and_byte_determinism()
-> Result<(), Box<dyn std::error::Error>> {
    let root = workspace_root()?;
    let options = SbomOptions::default();

    let (doc_a, json_a) = generate_spdx_sbom_json(&root, &options)?;
    let (doc_b, json_b) = generate_spdx_sbom_json(&root, &options)?;

    // Exact byte-for-byte determinism across consecutive runs.
    assert_eq!(doc_a, doc_b);
    assert_eq!(
        json_a, json_b,
        "SPDX 2.3 JSON output must be byte-for-byte deterministic"
    );

    // Core SPDX 2.3 header fields.
    assert_eq!(doc_a.spdx_version, SPDX_VERSION);
    assert_eq!(doc_a.data_license, SPDX_DATA_LICENSE);
    assert_eq!(doc_a.spdx_id, SPDX_DOCUMENT_ID);
    assert_eq!(doc_a.creation_info.created, DEFAULT_DETERMINISTIC_TIMESTAMP);
    assert!(
        !doc_a.comment.to_ascii_lowercase().contains("open source"),
        "FORGE SBOM must never describe FORGE as open source"
    );

    // Real Cargo.lock resolves >= 100 packages (workspace + third-party crates).
    assert!(
        doc_a.packages.len() >= 100,
        "expected >= 100 resolved packages in FORGE Cargo.lock, got {}",
        doc_a.packages.len()
    );

    // FORGE workspace packages declare PolyForm-Noncommercial-1.0.0.
    let forge_pack_pkg = doc_a
        .packages
        .iter()
        .find(|p| p.name == "forge-pack")
        .ok_or("missing workspace package `forge-pack` in SPDX SBOM")?;
    assert_eq!(forge_pack_pkg.license_concluded, POLYFORM_SPDX_ID);
    assert_eq!(forge_pack_pkg.license_declared, POLYFORM_SPDX_ID);
    assert_eq!(forge_pack_pkg.checksums, Vec::new());

    let forge_foundation_pkg = doc_a
        .packages
        .iter()
        .find(|p| p.name == "forge-foundation")
        .ok_or("missing workspace package `forge-foundation` in SPDX SBOM")?;
    assert_eq!(forge_foundation_pkg.license_concluded, POLYFORM_SPDX_ID);
    assert_eq!(forge_foundation_pkg.license_declared, POLYFORM_SPDX_ID);

    // Third-party crates retain their upstream licenses from THIRD_PARTY_NOTICES.txt + SHA-256.
    let serde_pkg = doc_a
        .packages
        .iter()
        .find(|p| p.name == "serde")
        .ok_or("missing third-party crate `serde` in SPDX SBOM")?;
    assert_eq!(serde_pkg.license_concluded, "MIT OR Apache-2.0");
    assert_eq!(serde_pkg.license_declared, "MIT OR Apache-2.0");
    assert_eq!(serde_pkg.checksums.len(), 1);
    assert_eq!(serde_pkg.checksums[0].algorithm, "SHA256");
    assert_eq!(serde_pkg.checksums[0].checksum_value.len(), 64);

    let subtle_pkg = doc_a
        .packages
        .iter()
        .find(|p| p.name == "subtle")
        .ok_or("missing third-party crate `subtle` in SPDX SBOM")?;
    assert_eq!(subtle_pkg.license_concluded, "BSD-3-Clause");

    // Relationships contain both DESCRIBES and non-empty DEPENDS_ON edges.
    let describes_count = doc_a
        .relationships
        .iter()
        .filter(|r| r.relationship_type == "DESCRIBES")
        .count();
    let depends_on_count = doc_a
        .relationships
        .iter()
        .filter(|r| r.relationship_type == "DEPENDS_ON")
        .count();
    assert!(describes_count > 0, "expected DESCRIBES relationships");
    assert!(depends_on_count > 50, "expected rich DEPENDS_ON graph");

    // Round-trip deserialize raw JSON to verify schema fidelity.
    let parsed: SpdxDocument = serde_json::from_str(&json_a)?;
    assert_eq!(parsed, doc_a);
    assert_eq!(render_spdx_sbom_json(&parsed)?, json_a);

    Ok(())
}

#[test]
fn spdx_sbom_cargo_lock_v3_and_unlisted_crate_falls_back_to_noassertion()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDirGuard::new("lock-v3")?;
    let lock_v3 = "\
# Synthetic Cargo.lock v3 fixture
version = 3

[[package]]
name = \"demo-app\"
version = \"0.2.0\"
dependencies = [
 \"unlisted-dep\",
]

[[package]]
name = \"unlisted-dep\"
version = \"1.0.0\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"
checksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"
";
    let parsed_lock = parse_cargo_lock(lock_v3)?;
    assert_eq!(parsed_lock.lock_version, 3);
    assert_eq!(parsed_lock.packages.len(), 2);

    fs::write(temp.path().join("Cargo.lock"), lock_v3)?;
    fs::write(
        temp.path().join("Cargo.toml"),
        "[package]\nname = \"demo-app\"\nversion = \"0.2.0\"\nlicense = \"PolyForm-Noncommercial-1.0.0\"\n",
    )?;

    let doc = generate_spdx_sbom(
        temp.path(),
        &SbomOptions::with_timestamp("2026-06-15T12:30:00Z"),
    )?;
    assert_eq!(doc.creation_info.created, "2026-06-15T12:30:00Z");
    assert_eq!(doc.packages.len(), 2);

    let unlisted = doc
        .packages
        .iter()
        .find(|p| p.name == "unlisted-dep")
        .ok_or("missing unlisted-dep")?;
    assert_eq!(
        unlisted.license_concluded, SPDX_NOASSERTION,
        "unlisted third-party crates must never receive fabricated licenses"
    );
    assert_eq!(unlisted.license_declared, SPDX_NOASSERTION);

    let invalid_ts = generate_spdx_sbom(temp.path(), &SbomOptions::with_timestamp("not-a-date"));
    assert_eq!(
        invalid_ts.err().map(|e| e.code()),
        Some(ERR_PACK_INVALID_ARGUMENT)
    );
    Ok(())
}

#[test]
fn cli_forge_pack_sbom_writes_out_file_and_parses_cleanly() -> Result<(), Box<dyn std::error::Error>>
{
    let root = workspace_root()?;
    let temp = TempDirGuard::new("cli-sbom")?;
    let sbom_out = temp.path().join("nested").join("sbom.spdx.json");
    let custom_ts = "2026-12-27T00:00:00Z";

    let cmd_out = Command::new(forge_pack_bin())
        .args([
            "sbom",
            &root.display().to_string(),
            "--out",
            &sbom_out.display().to_string(),
            "--deterministic-timestamp",
            custom_ts,
        ])
        .output()?;
    assert!(
        cmd_out.status.success(),
        "forge-pack sbom failed: {}",
        String::from_utf8_lossy(&cmd_out.stderr)
    );
    assert!(
        sbom_out.is_file(),
        "expected output sbom.spdx.json to exist"
    );

    let file_text = fs::read_to_string(&sbom_out)?;
    let parsed: SpdxDocument = serde_json::from_str(&file_text)?;
    assert_eq!(parsed.spdx_version, SPDX_VERSION);
    assert_eq!(parsed.data_license, SPDX_DATA_LICENSE);
    assert_eq!(parsed.spdx_id, SPDX_DOCUMENT_ID);
    assert_eq!(parsed.creation_info.created, custom_ts);
    assert!(parsed.packages.len() >= 100);

    // Stdout mode with identical timestamp must match file byte-for-byte.
    let stdout_cmd = Command::new(forge_pack_bin())
        .args([
            "sbom",
            &root.display().to_string(),
            "--deterministic-timestamp",
            custom_ts,
        ])
        .output()?;
    assert!(
        stdout_cmd.status.success(),
        "forge-pack sbom stdout failed: {}",
        String::from_utf8_lossy(&stdout_cmd.stderr)
    );
    let stdout_text = String::from_utf8(stdout_cmd.stdout)?;
    assert_eq!(stdout_text, file_text);

    Ok(())
}

fn run_stage_with_sbom_cli(
    bin_path: &Path,
    out_dir: &Path,
    license_file: &Path,
    notices_file: &Path,
) -> Result<StageReleaseReport, Box<dyn std::error::Error>> {
    let output = Command::new(forge_pack_bin())
        .args([
            "stage",
            "--binary",
            &bin_path.display().to_string(),
            "--output-dir",
            &out_dir.display().to_string(),
            "--name",
            "forge-p27b-release",
            "--version",
            "0.1.0",
            "--license-file",
            &license_file.display().to_string(),
            "--third-party-notices",
            &notices_file.display().to_string(),
            "--with-sbom",
            "--json",
        ])
        .output()?;
    assert!(
        output.status.success(),
        "forge-pack stage --with-sbom failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[test]
fn stage_with_sbom_produces_bundle_and_checksums_and_detects_single_byte_tamper()
-> Result<(), Box<dyn std::error::Error>> {
    let root = workspace_root()?;
    let root_license = root.join("LICENSE");
    let root_notices = root.join("THIRD_PARTY_NOTICES.txt");
    let bin_path = Path::new(forge_pack_bin());

    let temp_root: PathBuf;
    {
        let temp = TempDirGuard::new("stage-sbom")?;
        temp_root = temp.path().to_path_buf();
        let out_a = temp.path().join("dist-a");
        let out_b = temp.path().join("dist-b");

        let report_a = run_stage_with_sbom_cli(bin_path, &out_a, &root_license, &root_notices)?;
        let report_b = run_stage_with_sbom_cli(bin_path, &out_b, &root_license, &root_notices)?;

        assert!(report_a.verified);
        assert!(report_a.sbom_included);
        assert!(
            report_a.sbom_package_count.unwrap_or(0) >= 100,
            "expected >= 100 SBOM packages in staged release"
        );
        assert!(report_a.entries.iter().any(|e| e.path == "sbom.spdx.json"));
        assert!(report_a.entries.iter().any(|e| e.path == "LICENSE"));
        assert!(
            report_a
                .entries
                .iter()
                .any(|e| e.path == "THIRD_PARTY_NOTICES.txt")
        );

        // Byte-for-byte reproducibility across two runs with --with-sbom.
        assert_eq!(report_a.bundle_sha256, report_b.bundle_sha256);
        assert_eq!(
            fs::read(&report_a.bundle_path)?,
            fs::read(&report_b.bundle_path)?
        );

        // Verify staged bundle directory artifacts exist.
        let staged_dir = PathBuf::from(
            report_a
                .staged_bundle_dir
                .as_deref()
                .ok_or("expected staged_bundle_dir when --with-sbom is set")?,
        );
        assert!(staged_dir.join("LICENSE").is_file());
        assert!(staged_dir.join("THIRD_PARTY_NOTICES.txt").is_file());
        assert!(staged_dir.join("sbom.spdx.json").is_file());
        assert!(staged_dir.join("SHA256SUMS.txt").is_file());

        // Checksums file lists all expected files in sorted POSIX format.
        let sums_text = fs::read_to_string(staged_dir.join("SHA256SUMS.txt"))?;
        assert!(sums_text.contains("  LICENSE\n"));
        assert!(sums_text.contains("  THIRD_PARTY_NOTICES.txt\n"));
        assert!(sums_text.contains("  sbom.spdx.json\n"));

        // Verify SBOM inside staged directory parses cleanly.
        let staged_sbom: SpdxDocument =
            serde_json::from_str(&fs::read_to_string(staged_dir.join("sbom.spdx.json"))?)?;
        assert_eq!(staged_sbom.spdx_version, SPDX_VERSION);
        assert_eq!(
            Some(staged_sbom.packages.len()),
            report_a.sbom_package_count
        );

        // Clean verification passes via both library API and CLI `forge-pack verify --dir`.
        let lib_verified = verify_staged_bundle(&staged_dir)?;
        assert!(lib_verified.verified);
        assert_eq!(lib_verified.verified_file_count, report_a.entries.len());

        let zip_verified = verify_portable_bundle(
            Path::new(&report_a.bundle_path),
            Path::new(&report_a.checksums_path),
        )?;
        assert!(zip_verified.verified);

        let cli_verify_ok = Command::new(forge_pack_bin())
            .args([
                "verify",
                "--dir",
                &staged_dir.display().to_string(),
                "--json",
            ])
            .output()?;
        assert!(
            cli_verify_ok.status.success(),
            "forge-pack verify --dir failed: {}",
            String::from_utf8_lossy(&cli_verify_ok.stderr)
        );
        let cli_report: VerifyStagedBundleReport = serde_json::from_slice(&cli_verify_ok.stdout)?;
        assert!(cli_report.verified);
        assert_eq!(cli_report.verified_file_count, report_a.entries.len());

        // Flip 1 byte, truncate, or delete a staged file -> verify MUST reject deterministically.
        assert_tamper_truncation_and_missing_rejected(&staged_dir)?;
    }

    assert!(
        !temp_root.exists(),
        "RAII TempDirGuard must remove temporary test directory on Drop"
    );
    Ok(())
}

fn assert_tamper_truncation_and_missing_rejected(
    staged_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let sbom_file = staged_dir.join("sbom.spdx.json");
    let original_sbom = fs::read(&sbom_file)?;
    let mut tampered_sbom = original_sbom.clone();
    let mid = tampered_sbom.len() / 2;
    tampered_sbom[mid] ^= 0x01;
    fs::write(&sbom_file, &tampered_sbom)?;

    let lib_tamper_err = verify_staged_bundle(staged_dir).err();
    assert!(lib_tamper_err.is_some());
    if let Some(err) = lib_tamper_err {
        assert_eq!(err.code(), ERR_PACK_VERIFICATION_FAILED);
        assert!(
            err.to_string().contains("SHA-256 mismatch"),
            "expected clear SHA-256 mismatch message, got: {err}"
        );
    }

    let cli_tamper = Command::new(forge_pack_bin())
        .args(["verify", "--dir", &staged_dir.display().to_string()])
        .output()?;
    assert!(
        !cli_tamper.status.success(),
        "CLI verify must reject tampered staged bundle"
    );
    let stderr = String::from_utf8_lossy(&cli_tamper.stderr);
    assert!(
        stderr.contains("SHA-256 mismatch"),
        "expected clear SHA-256 mismatch on stderr, got: {stderr}"
    );

    // Truncated file MUST fail deterministically.
    fs::write(&sbom_file, &original_sbom[..original_sbom.len() / 2])?;
    let trunc_err = verify_staged_bundle(staged_dir).err();
    assert_eq!(
        trunc_err.map(|e| e.code()),
        Some(ERR_PACK_VERIFICATION_FAILED)
    );

    // Missing file MUST fail deterministically.
    fs::remove_file(&sbom_file)?;
    let missing_err = verify_staged_bundle(staged_dir).err();
    assert!(missing_err.is_some());
    if let Some(err) = missing_err {
        assert_eq!(err.code(), ERR_PACK_VERIFICATION_FAILED);
        assert!(err.to_string().contains("missing staged file"));
    }
    Ok(())
}
