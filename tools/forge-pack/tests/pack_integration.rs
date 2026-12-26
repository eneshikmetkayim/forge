//! Integration tests for `forge-pack`: deterministic portable bundles, SHA-256 tamper
//! detection, Windows 11 `AppxManifest.xml` schema validation, CLI end-to-end execution,
//! RAII temporary directory cleanup, and live workspace `unsafe` security auditing.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_pack::{
    APPROVED_UNSAFE_CRATES, ERR_PACK_INVALID_MANIFEST, ERR_PACK_VERIFICATION_FAILED,
    MsixManifestSpec, PortableBundleReport, PortableBundleSpec, VerifyBundleReport,
    audit_workspace, create_portable_bundle, generate_appx_manifest, validate_appx_manifest,
    verify_portable_bundle,
};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

/// RAII temporary directory guard that removes its unique OS temp folder on [`Drop`].
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> std::io::Result<Self> {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("forge-pack-test-{prefix}-{pid}-{id}"));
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

fn populate_sample_payload(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir.join("bin"))?;
    fs::create_dir_all(dir.join("docs"))?;
    fs::write(
        dir.join("bin").join("forge.exe"),
        b"MZ-FORGE-WIN11-X64-PAYLOAD",
    )?;
    fs::write(
        dir.join("docs").join("README.txt"),
        b"FORGE Portable Release Bundle\n",
    )?;
    fs::write(dir.join("LICENSE.txt"), b"Dual MIT / Apache-2.0\n")?;
    Ok(())
}

#[test]
fn deterministic_bundle_reproducibility_and_raii_cleanup() -> Result<(), Box<dyn std::error::Error>>
{
    let temp_root_path: PathBuf;
    {
        let temp = TempDirGuard::new("repro")?;
        temp_root_path = temp.path().to_path_buf();

        let payload_dir = temp.path().join("payload");
        let out_a = temp.path().join("out_a");
        let out_b = temp.path().join("out_b");
        populate_sample_payload(&payload_dir)?;

        let report_a = create_portable_bundle(&PortableBundleSpec {
            input_dir: payload_dir.clone(),
            output_dir: out_a.clone(),
            name: String::from("forge-sdk"),
            version: String::from("0.1.0"),
        })?;
        let report_b = create_portable_bundle(&PortableBundleSpec {
            input_dir: payload_dir,
            output_dir: out_b.clone(),
            name: String::from("forge-sdk"),
            version: String::from("0.1.0"),
        })?;

        assert_eq!(report_a.bundle_sha256, report_b.bundle_sha256);
        assert_eq!(report_a.bundle_size_bytes, report_b.bundle_size_bytes);
        assert_eq!(report_a.entries, report_b.entries);
        assert_eq!(report_a.entries.len(), 3);

        let zip_a = fs::read(out_a.join("forge-sdk-0.1.0.zip"))?;
        let zip_b = fs::read(out_b.join("forge-sdk-0.1.0.zip"))?;
        assert_eq!(
            zip_a, zip_b,
            "identical inputs must yield byte-identical ZIPs"
        );

        let sums_a = fs::read_to_string(out_a.join("SHA256SUMS.txt"))?;
        let sums_b = fs::read_to_string(out_b.join("SHA256SUMS.txt"))?;
        assert_eq!(sums_a, sums_b);

        let verified = verify_portable_bundle(
            &out_a.join("forge-sdk-0.1.0.zip"),
            &out_a.join("SHA256SUMS.txt"),
        )?;
        assert!(verified.verified);
        assert_eq!(verified.verified_entry_count, 3);
        assert_eq!(verified.bundle_sha256, report_a.bundle_sha256);
    }

    assert!(
        !temp_root_path.exists(),
        "RAII TempDirGuard must remove temporary test directory on Drop"
    );
    Ok(())
}

#[test]
fn tamper_detection_rejects_single_bit_flip_in_zip_or_checksums()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDirGuard::new("tamper")?;
    let payload_dir = temp.path().join("payload");
    let out_dir = temp.path().join("out");
    populate_sample_payload(&payload_dir)?;

    let report = create_portable_bundle(&PortableBundleSpec {
        input_dir: payload_dir,
        output_dir: out_dir.clone(),
        name: String::from("forge-core"),
        version: String::from("0.1.0"),
    })?;

    let bundle_path = out_dir.join(&report.bundle_filename);
    let checksums_path = out_dir.join("SHA256SUMS.txt");

    // 1. Flip a single bit inside the ZIP archive bytes -> verify MUST fail.
    let mut tampered_zip = fs::read(&bundle_path)?;
    let mid = tampered_zip.len() / 2;
    tampered_zip[mid] ^= 0x01;
    let tampered_path = out_dir.join("tampered.zip");
    fs::write(&tampered_path, &tampered_zip)?;

    let err = verify_portable_bundle(&tampered_path, &checksums_path).err();
    assert!(err.is_some());
    if let Some(e) = err {
        assert_eq!(e.code(), ERR_PACK_VERIFICATION_FAILED);
    }

    // 2. Flip a character in SHA256SUMS.txt -> verify MUST fail.
    let original_sums = fs::read_to_string(&checksums_path)?;
    let replacement = if original_sums.contains("00") {
        original_sums.replacen("00", "ff", 1)
    } else {
        original_sums.replacen('a', "b", 1)
    };
    let bad_sums_path = out_dir.join("SHA256SUMS.bad.txt");
    fs::write(&bad_sums_path, replacement)?;

    let sums_err = verify_portable_bundle(&bundle_path, &bad_sums_path).err();
    assert!(sums_err.is_some());
    if let Some(e) = sums_err {
        assert_eq!(e.code(), ERR_PACK_VERIFICATION_FAILED);
    }

    Ok(())
}

#[test]
fn cli_bundle_verify_and_manifest_end_to_end_json() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDirGuard::new("cli")?;
    let payload_dir = temp.path().join("payload");
    let out_dir = temp.path().join("out");
    let manifest_path = temp.path().join("AppxManifest.xml");
    populate_sample_payload(&payload_dir)?;

    // 1. forge-pack bundle --json
    let bundle_cmd = Command::new(forge_pack_bin())
        .args([
            "bundle",
            "--input",
            &payload_dir.display().to_string(),
            "--output",
            &out_dir.display().to_string(),
            "--name",
            "forge-cli-pkg",
            "--version",
            "0.1.0",
            "--json",
        ])
        .output()?;
    assert!(
        bundle_cmd.status.success(),
        "bundle failed: {}",
        String::from_utf8_lossy(&bundle_cmd.stderr)
    );
    let bundle_report: PortableBundleReport = serde_json::from_slice(&bundle_cmd.stdout)?;
    assert_eq!(bundle_report.entries.len(), 3);

    // 2. forge-pack verify --json
    let verify_cmd = Command::new(forge_pack_bin())
        .args([
            "verify",
            "--bundle",
            &bundle_report.bundle_path,
            "--checksums",
            &bundle_report.checksums_path,
            "--json",
        ])
        .output()?;
    assert!(
        verify_cmd.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_cmd.stderr)
    );
    let verify_report: VerifyBundleReport = serde_json::from_slice(&verify_cmd.stdout)?;
    assert!(verify_report.verified);
    assert_eq!(verify_report.bundle_sha256, bundle_report.bundle_sha256);

    // 3. forge-pack manifest --json
    let manifest_cmd = Command::new(forge_pack_bin())
        .args([
            "manifest",
            "--name",
            "Forge.Desktop.Win11",
            "--publisher",
            "CN=FORGE Project",
            "--version",
            "0.1.0.0",
            "--executable",
            "bin\\forge.exe",
            "--display-name",
            "FORGE <Win11> & \"Native\" SDK",
            "--output",
            &manifest_path.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        manifest_cmd.status.success(),
        "manifest failed: {}",
        String::from_utf8_lossy(&manifest_cmd.stderr)
    );

    let xml = fs::read_to_string(&manifest_path)?;
    assert!(xml.contains("&lt;Win11&gt; &amp; &quot;Native&quot;"));
    let validated = validate_appx_manifest(&xml)?;
    assert!(validated.valid);
    assert_eq!(validated.name, "Forge.Desktop.Win11");
    assert_eq!(validated.version, "0.1.0.0");
    assert_eq!(validated.min_version, "10.0.22000.0");
    assert!(validated.run_full_trust);

    // 4. Reject invalid manifest via CLI
    let bad_manifest = Command::new(forge_pack_bin())
        .args([
            "manifest",
            "--name",
            "Forge.Bad",
            "--publisher",
            "INVALID-NO-CN",
            "--version",
            "0.1",
            "--executable",
            "forge.exe",
            "--display-name",
            "Bad",
            "--output",
            &temp.path().join("bad.xml").display().to_string(),
        ])
        .output()?;
    assert!(!bad_manifest.status.success());

    Ok(())
}

#[test]
fn manifest_rejects_injection_and_malformed_specs() {
    let cases = [
        // 3-part version instead of 4-part
        MsixManifestSpec::new_windows11_x64("Forge.App", "CN=FORGE", "0.1.0", "app.exe", "App"),
        // Publisher missing CN=
        MsixManifestSpec::new_windows11_x64("Forge.App", "OU=FORGE", "0.1.0.0", "app.exe", "App"),
        // Identity name with XML injection
        MsixManifestSpec::new_windows11_x64(
            "Forge\" /><Evil>",
            "CN=FORGE",
            "0.1.0.0",
            "app.exe",
            "App",
        ),
        // Executable path traversal
        MsixManifestSpec::new_windows11_x64(
            "Forge.App",
            "CN=FORGE",
            "0.1.0.0",
            "..\\evil.exe",
            "App",
        ),
        // Non-exe executable
        MsixManifestSpec::new_windows11_x64("Forge.App", "CN=FORGE", "0.1.0.0", "app.bat", "App"),
        // Unsupported architecture
        MsixManifestSpec {
            processor_architecture: String::from("arm64"),
            ..MsixManifestSpec::new_windows11_x64(
                "Forge.App",
                "CN=FORGE",
                "0.1.0.0",
                "app.exe",
                "App",
            )
        },
    ];

    for spec in cases {
        let err = generate_appx_manifest(&spec).err();
        assert!(err.is_some(), "expected error for invalid spec: {spec:?}");
        if let Some(e) = err {
            assert_eq!(e.code(), ERR_PACK_INVALID_MANIFEST);
        }
    }
}

#[test]
fn workspace_unsafe_boundary_audit_passes() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("could not resolve FORGE workspace root from CARGO_MANIFEST_DIR")?;

    let audit = audit_workspace(workspace_root)?;
    audit.assert_clean()?;

    assert_eq!(
        audit.total_crates - audit.forbid_unsafe_crates,
        APPROVED_UNSAFE_CRATES.len(),
        "every crate outside APPROVED_UNSAFE_CRATES must declare #![forbid(unsafe_code)]"
    );

    for site in &audit.src_unsafe_sites {
        assert!(
            APPROVED_UNSAFE_CRATES.contains(&site.crate_path.as_str()),
            "unapproved unsafe site at {}:{}",
            site.file_path,
            site.line
        );
        assert!(
            site.has_safety_comment,
            "missing // SAFETY: or # Safety comment at {}:{}",
            site.file_path, site.line
        );
    }

    // Confirm all 3 allowlisted crates were actually audited and had non-zero unsafe sites.
    for &allowed in APPROVED_UNSAFE_CRATES {
        let count = audit
            .src_unsafe_sites
            .iter()
            .filter(|s| s.crate_path == allowed)
            .count();
        assert!(
            count > 0,
            "expected audited unsafe sites inside allowlisted crate `{allowed}`"
        );
    }

    Ok(())
}
