//! Integration tests for `forge-pack`: deterministic portable bundles, SHA-256 tamper
//! detection, Windows 11 `AppxManifest.xml` schema validation, CLI end-to-end execution,
//! RAII temporary directory cleanup, and live workspace `unsafe` security auditing.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_pack::{
    APPROVED_UNSAFE_CRATES, ERR_PACK_INVALID_ARGUMENT, ERR_PACK_INVALID_MANIFEST,
    ERR_PACK_VERIFICATION_FAILED, ExtractBundleReport, FORGE_REQUIRED_NOTICE, MsixManifestSpec,
    POLYFORM_NONCOMMERCIAL_URL, PortableBundleReport, PortableBundleSpec, StageReleaseReport,
    StageReleaseSpec, VerifyBundleReport, audit_workspace, create_portable_bundle,
    extract_portable_bundle, generate_appx_manifest, parse_sha256sums, stage_release_bundle,
    validate_appx_manifest, validate_license_notice, verify_portable_bundle,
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

fn workspace_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("could not resolve FORGE workspace root from CARGO_MANIFEST_DIR")?;
    Ok(root.to_path_buf())
}

fn populate_sample_payload(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let root = workspace_root()?;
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
    fs::copy(root.join("LICENSE"), dir.join("LICENSE"))?;
    fs::copy(
        root.join("THIRD_PARTY_NOTICES.txt"),
        dir.join("THIRD_PARTY_NOTICES.txt"),
    )?;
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
            license_file: None,
            third_party_notices: None,
            require_license: true,
        })?;
        let report_b = create_portable_bundle(&PortableBundleSpec {
            input_dir: payload_dir,
            output_dir: out_b.clone(),
            name: String::from("forge-sdk"),
            version: String::from("0.1.0"),
            license_file: None,
            third_party_notices: None,
            require_license: true,
        })?;

        assert_eq!(report_a.bundle_sha256, report_b.bundle_sha256);
        assert_eq!(report_a.bundle_size_bytes, report_b.bundle_size_bytes);
        assert_eq!(report_a.entries, report_b.entries);
        assert_eq!(report_a.entries.len(), 4);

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
        assert_eq!(verified.verified_entry_count, 4);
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
        license_file: None,
        third_party_notices: None,
        require_license: true,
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

    // 1. forge-pack bundle --require-license --json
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
            "--require-license",
            "--json",
        ])
        .output()?;
    assert!(
        bundle_cmd.status.success(),
        "bundle failed: {}",
        String::from_utf8_lossy(&bundle_cmd.stderr)
    );
    let bundle_report: PortableBundleReport = serde_json::from_slice(&bundle_cmd.stdout)?;
    assert_eq!(bundle_report.entries.len(), 4);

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

/// Discovers `makeappx.exe` from the standard Windows 11 Kits installation path
/// (`C:\Program Files (x86)\Windows Kits\10\bin\<version>\x64\makeappx.exe`), preferring
/// Windows 11 SDK `10.0.26100.0` or the highest installed SDK version.
fn discover_windows_sdk_makeappx() -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let preferred =
        PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\makeappx.exe");
    if preferred.is_file() {
        return Some(preferred);
    }
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(kits_bin) {
        let mut candidates: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path().join("x64").join("makeappx.exe"))
            .filter(|path| path.is_file())
            .collect();
        candidates.sort();
        if let Some(latest) = candidates.pop() {
            return Some(latest);
        }
    }
    None
}

/// Minimal valid 1x1 transparent PNG bytes used for temporary MSIX staging tests.
const MINIMAL_1X1_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x64, 0xF8, 0xCF, 0xC0,
    0x0F, 0x00, 0x03, 0x86, 0x01, 0x80, 0x5A, 0x34, 0x7D, 0x6B, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

fn stage_real_binary_payload(
    staging_dir: &Path,
    bin_name: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    fs::create_dir_all(staging_dir.join("bin"))?;
    let original_bin_bytes = fs::read(forge_pack_bin())?;
    assert!(
        !original_bin_bytes.is_empty(),
        "compiled forge-pack executable must be non-empty"
    );
    fs::write(staging_dir.join("bin").join(bin_name), &original_bin_bytes)?;
    fs::write(
        staging_dir.join("README.txt"),
        b"FORGE Windows 11 x64 Portable Release Bundle\n",
    )?;
    let manifest_xml = generate_appx_manifest(&MsixManifestSpec::new_windows11_x64(
        "Forge.Pack.Portable",
        "CN=FORGE Project",
        "0.1.0.0",
        "bin\\forge-pack.exe",
        "FORGE Packager",
    ))?;
    fs::write(
        staging_dir.join("AppxManifest.xml"),
        manifest_xml.as_bytes(),
    )?;
    Ok(original_bin_bytes)
}

fn assert_single_byte_tamper_blocks_verify_and_extract(
    bundle_report: &PortableBundleReport,
    dist_dir: &Path,
    tampered_extract_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut tampered_bytes = fs::read(&bundle_report.bundle_path)?;
    let flip_index = tampered_bytes.len() / 3;
    tampered_bytes[flip_index] ^= 0x01;
    let tampered_zip_path = dist_dir.join("forge-win11-x64-0.1.0-tampered.zip");
    fs::write(&tampered_zip_path, &tampered_bytes)?;

    let checksums_path = Path::new(&bundle_report.checksums_path);
    let verify_err = verify_portable_bundle(&tampered_zip_path, checksums_path).err();
    assert!(verify_err.is_some());
    if let Some(err) = verify_err {
        assert_eq!(err.code(), ERR_PACK_VERIFICATION_FAILED);
    }

    let extract_err =
        extract_portable_bundle(&tampered_zip_path, checksums_path, tampered_extract_dir).err();
    assert!(extract_err.is_some());
    if let Some(err) = extract_err {
        assert_eq!(err.code(), ERR_PACK_VERIFICATION_FAILED);
    }
    assert!(
        !tampered_extract_dir.exists(),
        "failed verification must not create or populate extraction directory"
    );
    Ok(())
}

fn assert_unpacked_binary_executes_cleanly(
    installed_bin: &Path,
    install_dir: &Path,
    bundle_report: &PortableBundleReport,
) -> Result<(), Box<dyn std::error::Error>> {
    let version_out = Command::new(installed_bin)
        .current_dir(install_dir)
        .arg("--version")
        .output()?;
    assert!(
        version_out.status.success(),
        "unpacked binary --version failed: {}",
        String::from_utf8_lossy(&version_out.stderr)
    );
    let version_stdout = String::from_utf8_lossy(&version_out.stdout);
    assert!(
        version_stdout.contains("forge-pack"),
        "unexpected unpacked --version stdout: {version_stdout}"
    );

    let self_verify_out = Command::new(installed_bin)
        .current_dir(install_dir)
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
        self_verify_out.status.success(),
        "unpacked binary verify failed: {}",
        String::from_utf8_lossy(&self_verify_out.stderr)
    );
    let self_verify_report: VerifyBundleReport = serde_json::from_slice(&self_verify_out.stdout)?;
    assert!(self_verify_report.verified);
    assert_eq!(self_verify_report.verified_entry_count, 5);
    assert_eq!(
        self_verify_report.bundle_sha256,
        bundle_report.bundle_sha256
    );
    Ok(())
}

#[test]
fn e2e_portable_bundle_real_binary_install_and_execute_outside_target()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDirGuard::new("e2e-real-bin")?;
    let staging_dir = temp.path().join("staging");
    let dist_dir = temp.path().join("dist");
    let install_dir = temp.path().join("installed");
    let tampered_extract_dir = temp.path().join("tampered-extract");

    let bin_name = if cfg!(windows) {
        "forge-pack.exe"
    } else {
        "forge-pack"
    };
    let original_bin_bytes = stage_real_binary_payload(&staging_dir, bin_name)?;
    let root = workspace_root()?;
    let root_license = root.join("LICENSE");
    let root_notices = root.join("THIRD_PARTY_NOTICES.txt");

    let bundle_cmd = Command::new(forge_pack_bin())
        .args([
            "bundle",
            "--input",
            &staging_dir.display().to_string(),
            "--output",
            &dist_dir.display().to_string(),
            "--name",
            "forge-win11-x64",
            "--version",
            "0.1.0",
            "--license-file",
            &root_license.display().to_string(),
            "--third-party-notices",
            &root_notices.display().to_string(),
            "--require-license",
            "--json",
        ])
        .output()?;
    assert!(
        bundle_cmd.status.success(),
        "bundle failed: {}",
        String::from_utf8_lossy(&bundle_cmd.stderr)
    );
    let bundle_report: PortableBundleReport = serde_json::from_slice(&bundle_cmd.stdout)?;
    assert_eq!(bundle_report.bundle_filename, "forge-win11-x64-0.1.0.zip");
    assert_eq!(bundle_report.entries.len(), 5);

    let sums_text = fs::read_to_string(&bundle_report.checksums_path)?;
    let parsed_sums = parse_sha256sums(&sums_text)?;
    assert_eq!(parsed_sums.archive_filename, "forge-win11-x64-0.1.0.zip");
    assert_eq!(parsed_sums.archive_sha256, bundle_report.bundle_sha256);
    let expected_rel_bin = format!("bin/{bin_name}");
    for expected_path in [
        "AppxManifest.xml",
        "LICENSE",
        "README.txt",
        "THIRD_PARTY_NOTICES.txt",
        expected_rel_bin.as_str(),
    ] {
        assert!(
            parsed_sums.entries.contains_key(expected_path),
            "SHA256SUMS.txt missing expected payload entry `{expected_path}`"
        );
    }

    assert_single_byte_tamper_blocks_verify_and_extract(
        &bundle_report,
        &dist_dir,
        &tampered_extract_dir,
    )?;

    let extract_cmd = Command::new(forge_pack_bin())
        .args([
            "extract",
            "--bundle",
            &bundle_report.bundle_path,
            "--checksums",
            &bundle_report.checksums_path,
            "--output",
            &install_dir.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        extract_cmd.status.success(),
        "extract failed: {}",
        String::from_utf8_lossy(&extract_cmd.stderr)
    );
    let extract_report: ExtractBundleReport = serde_json::from_slice(&extract_cmd.stdout)?;
    assert!(extract_report.verified);
    assert_eq!(extract_report.extracted_files.len(), 5);
    assert_eq!(extract_report.bundle_sha256, bundle_report.bundle_sha256);

    assert_eq!(
        fs::read(install_dir.join("LICENSE"))?,
        fs::read(&root_license)?
    );
    assert_eq!(
        fs::read(install_dir.join("THIRD_PARTY_NOTICES.txt"))?,
        fs::read(&root_notices)?
    );

    let installed_bin = install_dir.join("bin").join(bin_name);
    assert!(installed_bin.is_file());
    assert_eq!(fs::read(&installed_bin)?, original_bin_bytes);

    assert_unpacked_binary_executes_cleanly(&installed_bin, &install_dir, &bundle_report)?;
    Ok(())
}

fn verify_makeappx_pack_round_trip(
    makeappx_path: &Path,
    manifest_xml: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDirGuard::new("makeappx-pack")?;
    let msix_staging = temp.path().join("msix-staging");
    fs::create_dir_all(msix_staging.join("Assets"))?;
    fs::create_dir_all(msix_staging.join("bin"))?;

    fs::write(
        msix_staging.join("AppxManifest.xml"),
        manifest_xml.as_bytes(),
    )?;
    for asset in [
        "StoreLogo.png",
        "Square150x150Logo.png",
        "Square44x44Logo.png",
    ] {
        fs::write(msix_staging.join("Assets").join(asset), MINIMAL_1X1_PNG)?;
    }
    fs::copy(
        forge_pack_bin(),
        msix_staging.join("bin").join("forge-pack.exe"),
    )?;

    let out_msix = temp.path().join("forge-runtime-win11.msix");
    let pack_out = Command::new(makeappx_path)
        .args([
            "pack",
            "/d",
            &msix_staging.display().to_string(),
            "/p",
            &out_msix.display().to_string(),
            "/o",
        ])
        .output()?;
    assert!(
        pack_out.status.success(),
        "MakeAppx.exe ({}) pack failed:\nstdout: {}\nstderr: {}",
        makeappx_path.display(),
        String::from_utf8_lossy(&pack_out.stdout),
        String::from_utf8_lossy(&pack_out.stderr),
    );

    let msix_bytes = fs::read(&out_msix)?;
    assert!(
        msix_bytes.len() > 1024,
        "generated .msix must contain packed executable and manifest"
    );
    assert_eq!(
        &msix_bytes[..4],
        b"PK\x03\x04",
        "generated .msix must begin with PKZIP local file header magic"
    );
    Ok(())
}

#[test]
fn e2e_appx_manifest_schema_well_formedness_and_optional_makeappx_pack()
-> Result<(), Box<dyn std::error::Error>> {
    let spec = MsixManifestSpec::new_windows11_x64(
        "Forge.Runtime.Win11",
        "CN=FORGE Project, O=FORGE Contributors",
        "0.1.0.0",
        "bin\\forge-pack.exe",
        "FORGE Windows 11 SDK",
    );
    let xml = generate_appx_manifest(&spec)?;

    assert!(xml.contains("\n  <Identity "));
    assert!(xml.contains("\n  <Properties>\n    <DisplayName>"));
    assert!(xml.contains("\n  <Dependencies>\n    <TargetDeviceFamily "));
    assert!(xml.contains("\n  <Applications>\n    <Application "));
    assert!(xml.contains("EntryPoint=\"Windows.FullTrustApplication\""));

    let report = validate_appx_manifest(&xml)?;
    assert!(report.valid);
    assert_eq!(report.name, "Forge.Runtime.Win11");
    assert_eq!(report.publisher, "CN=FORGE Project, O=FORGE Contributors");
    assert_eq!(report.version, "0.1.0.0");
    assert_eq!(report.processor_architecture, "x64");
    assert_eq!(report.target_device_family, "Windows.Desktop");
    assert_eq!(report.min_version, "10.0.22000.0");
    assert_eq!(report.executable, "bin\\forge-pack.exe");
    assert_eq!(
        report.entry_point.as_deref(),
        Some("Windows.FullTrustApplication")
    );
    assert!(report.run_full_trust);

    for invalid_xml in [
        xml.replace(" EntryPoint=\"Windows.FullTrustApplication\"", ""),
        xml.replace("Name=\"Windows.Desktop\"", "Name=\"Windows.Universal\""),
        xml.replace("</Properties>", "</Dependencies>"),
        xml.replacen("</Applications>", "", 1),
    ] {
        let err = validate_appx_manifest(&invalid_xml).err();
        assert!(
            err.is_some(),
            "expected invalid manifest XML to be rejected"
        );
        if let Some(e) = err {
            assert_eq!(e.code(), ERR_PACK_INVALID_MANIFEST);
        }
    }

    if let Some(makeappx_path) = discover_windows_sdk_makeappx() {
        verify_makeappx_pack_round_trip(&makeappx_path, &xml)?;
    }

    Ok(())
}

#[test]
fn license_validation_accepts_root_license_and_rejects_truncated_or_altered_notice()
-> Result<(), Box<dyn std::error::Error>> {
    let root = workspace_root()?;
    let authoritative = fs::read_to_string(root.join("LICENSE"))?;
    validate_license_notice(&authoritative)?;

    let invalid_cases = [
        // Empty text
        String::new(),
        // Old 2-line ASCII stub without URL, terms, or exact diacritic/repo URL
        String::from(
            "PolyForm Noncommercial License 1.0.0\nRequired Notice: Copyright (c) 2026 Enes Hikmet Kayim\n",
        ),
        // Missing canonical PolyForm URL
        authoritative.replace(
            POLYFORM_NONCOMMERCIAL_URL,
            "https://example.invalid/license",
        ),
        // Altered surname diacritic (`Kayım` -> `Kayim`)
        authoritative.replace("Enes Hikmet Kayım", "Enes Hikmet Kayim"),
        // Omitted repository URL in Required Notice line
        authoritative.replace(
            FORGE_REQUIRED_NOTICE,
            "Required Notice: Copyright (c) 2026 Enes Hikmet Kayım",
        ),
        // Truncated license missing terms sections even with URL and notice intact
        format!(
            "# PolyForm Noncommercial License 1.0.0\n{FORGE_REQUIRED_NOTICE}\n<{POLYFORM_NONCOMMERCIAL_URL}>\n"
        ),
    ];

    for bad_text in invalid_cases {
        let err = validate_license_notice(&bad_text).err();
        assert!(
            err.is_some(),
            "expected invalid/truncated license text to be rejected: {bad_text:?}"
        );
        if let Some(e) = err {
            assert_eq!(e.code(), ERR_PACK_INVALID_ARGUMENT);
        }
    }

    Ok(())
}

fn assert_bundle_rejected(spec: &PortableBundleSpec) {
    let err = create_portable_bundle(spec).err();
    assert!(err.is_some(), "expected bundle error for spec: {spec:?}");
    if let Some(e) = err {
        assert_eq!(e.code(), ERR_PACK_INVALID_ARGUMENT);
    }
}

#[test]
fn bundle_rejects_missing_conflicting_or_invalid_license_and_notices()
-> Result<(), Box<dyn std::error::Error>> {
    let root = workspace_root()?;
    let root_license = root.join("LICENSE");
    let root_notices = root.join("THIRD_PARTY_NOTICES.txt");
    let temp = TempDirGuard::new("license-enforce")?;

    let bare_payload = temp.path().join("bare-payload");
    fs::create_dir_all(&bare_payload)?;
    fs::write(bare_payload.join("app.exe"), b"MZ-FORGE")?;

    // 1. --require-license with no LICENSE in input_dir must fail cleanly.
    assert_bundle_rejected(&PortableBundleSpec {
        input_dir: bare_payload.clone(),
        output_dir: temp.path().join("out-missing"),
        name: String::from("forge-test"),
        version: String::from("0.1.0"),
        license_file: None,
        third_party_notices: None,
        require_license: true,
    });

    // 2. Truncated LICENSE.txt inside input_dir must fail under require_license.
    let bad_license_payload = temp.path().join("bad-license-payload");
    fs::create_dir_all(&bad_license_payload)?;
    fs::write(bad_license_payload.join("app.exe"), b"MZ-FORGE")?;
    fs::write(
        bad_license_payload.join("LICENSE.txt"),
        b"PolyForm Noncommercial License 1.0.0\nRequired Notice: Copyright (c) 2026 Enes Hikmet Kayim\n",
    )?;
    assert_bundle_rejected(&PortableBundleSpec {
        input_dir: bad_license_payload,
        output_dir: temp.path().join("out-truncated"),
        name: String::from("forge-test"),
        version: String::from("0.1.0"),
        license_file: None,
        third_party_notices: None,
        require_license: true,
    });

    // 3. Conflicting LICENSE in input_dir when --license-file is passed must fail.
    let conflict_payload = temp.path().join("conflict-payload");
    fs::create_dir_all(&conflict_payload)?;
    fs::write(conflict_payload.join("app.exe"), b"MZ-FORGE")?;
    fs::write(
        conflict_payload.join("LICENSE"),
        b"different license body\n",
    )?;
    assert_bundle_rejected(&PortableBundleSpec {
        input_dir: conflict_payload,
        output_dir: temp.path().join("out-conflict"),
        name: String::from("forge-test"),
        version: String::from("0.1.0"),
        license_file: Some(root_license.clone()),
        third_party_notices: None,
        require_license: true,
    });

    // 4. Empty --third-party-notices file must fail cleanly.
    let empty_notices = temp.path().join("empty-notices.txt");
    fs::write(&empty_notices, b"   \n\t\n")?;
    assert_bundle_rejected(&PortableBundleSpec {
        input_dir: bare_payload,
        output_dir: temp.path().join("out-empty-notices"),
        name: String::from("forge-test"),
        version: String::from("0.1.0"),
        license_file: Some(root_license.clone()),
        third_party_notices: Some(empty_notices),
        require_license: true,
    });

    // 5. Identical LICENSE already in input_dir deduplicates cleanly with --license-file.
    let identical_payload = temp.path().join("identical-payload");
    fs::create_dir_all(&identical_payload)?;
    fs::write(identical_payload.join("app.exe"), b"MZ-FORGE")?;
    fs::copy(&root_license, identical_payload.join("LICENSE"))?;
    let ok_report = create_portable_bundle(&PortableBundleSpec {
        input_dir: identical_payload,
        output_dir: temp.path().join("out-identical"),
        name: String::from("forge-test"),
        version: String::from("0.1.0"),
        license_file: Some(root_license),
        third_party_notices: Some(root_notices),
        require_license: true,
    })?;
    assert_eq!(ok_report.entries.len(), 3);
    assert!(ok_report.entries.iter().any(|e| e.path == "LICENSE"));
    assert!(
        ok_report
            .entries
            .iter()
            .any(|e| e.path == "THIRD_PARTY_NOTICES.txt")
    );

    Ok(())
}

fn run_stage_cli_json(
    bin_path: &Path,
    output_dir: &Path,
    license_file: &Path,
    notices_file: &Path,
) -> Result<StageReleaseReport, Box<dyn std::error::Error>> {
    let output = Command::new(forge_pack_bin())
        .args([
            "stage",
            "--binary",
            &bin_path.display().to_string(),
            "--output-dir",
            &output_dir.display().to_string(),
            "--name",
            "forge-release-win11-x64",
            "--version",
            "0.1.0",
            "--license-file",
            &license_file.display().to_string(),
            "--third-party-notices",
            &notices_file.display().to_string(),
            "--msix-publisher",
            "CN=FORGE Project",
            "--msix-name",
            "Forge.Release.Win11",
            "--json",
        ])
        .output()?;
    assert!(
        output.status.success(),
        "forge-pack stage failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn assert_staged_exe_executes_and_verifies(
    staged_exe: &Path,
    install_dir: &Path,
    report: &StageReleaseReport,
) -> Result<(), Box<dyn std::error::Error>> {
    let version_out = Command::new(staged_exe)
        .current_dir(install_dir)
        .arg("--version")
        .output()?;
    assert!(version_out.status.success());
    assert!(String::from_utf8_lossy(&version_out.stdout).contains("forge-pack"));

    let verify_out = Command::new(staged_exe)
        .current_dir(install_dir)
        .args([
            "verify",
            "--bundle",
            &report.bundle_path,
            "--checksums",
            &report.checksums_path,
            "--json",
        ])
        .output()?;
    assert!(verify_out.status.success());
    let verified: VerifyBundleReport = serde_json::from_slice(&verify_out.stdout)?;
    assert!(verified.verified);
    assert_eq!(verified.bundle_sha256, report.bundle_sha256);
    assert_eq!(verified.verified_entry_count, 4);
    Ok(())
}

#[test]
fn e2e_stage_release_bundle_cli_extract_and_execute_outside_target()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDirGuard::new("e2e-stage")?;
    let dist_a = temp.path().join("dist-a");
    let dist_b = temp.path().join("dist-b");
    let install_dir = temp.path().join("installed-stage");

    let root = workspace_root()?;
    let root_license = root.join("LICENSE");
    let root_notices = root.join("THIRD_PARTY_NOTICES.txt");
    let bin_path = Path::new(forge_pack_bin());
    let bin_name = bin_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("failed to determine forge-pack binary filename")?;
    let original_bin_bytes = fs::read(bin_path)?;

    // 1. Single-command validated release staging via `forge-pack stage --json`.
    let report_a = run_stage_cli_json(bin_path, &dist_a, &root_license, &root_notices)?;
    assert!(report_a.verified);
    assert!(report_a.manifest_included);
    assert_eq!(
        report_a.bundle_filename,
        "forge-release-win11-x64-0.1.0.zip"
    );
    assert_eq!(report_a.staged_binaries, vec![format!("bin/{bin_name}")]);
    assert_eq!(report_a.entries.len(), 4);
    assert_eq!(report_a.verified_entry_count, 4);

    let manifest_report = report_a
        .manifest
        .as_ref()
        .ok_or("expected validated AppxManifest report")?;
    assert!(manifest_report.valid);
    assert_eq!(manifest_report.name, "Forge.Release.Win11");
    assert_eq!(manifest_report.publisher, "CN=FORGE Project");
    assert_eq!(manifest_report.version, "0.1.0.0");
    assert_eq!(manifest_report.executable, format!("bin\\{bin_name}"));

    // 2. Reproducibility check: second `stage` produces byte-identical archive & checksums.
    let report_b = run_stage_cli_json(bin_path, &dist_b, &root_license, &root_notices)?;
    assert_eq!(report_a.bundle_sha256, report_b.bundle_sha256);
    assert_eq!(
        fs::read(&report_a.bundle_path)?,
        fs::read(&report_b.bundle_path)?
    );
    assert_eq!(
        fs::read_to_string(&report_a.checksums_path)?,
        fs::read_to_string(&report_b.checksums_path)?
    );

    // 3. Extract the staged bundle via `forge-pack extract --json` outside target/.
    let extract_cmd = Command::new(forge_pack_bin())
        .args([
            "extract",
            "--bundle",
            &report_a.bundle_path,
            "--checksums",
            &report_a.checksums_path,
            "--output",
            &install_dir.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        extract_cmd.status.success(),
        "forge-pack extract failed: {}",
        String::from_utf8_lossy(&extract_cmd.stderr)
    );
    let extract_report: ExtractBundleReport = serde_json::from_slice(&extract_cmd.stdout)?;
    assert!(extract_report.verified);
    assert_eq!(extract_report.extracted_files.len(), 4);
    assert_eq!(extract_report.bundle_sha256, report_a.bundle_sha256);

    assert_eq!(
        fs::read(install_dir.join("LICENSE"))?,
        fs::read(&root_license)?
    );
    assert_eq!(
        fs::read(install_dir.join("THIRD_PARTY_NOTICES.txt"))?,
        fs::read(&root_notices)?
    );
    let revalidated =
        validate_appx_manifest(&fs::read_to_string(install_dir.join("AppxManifest.xml"))?)?;
    assert!(revalidated.valid);

    let staged_exe = install_dir.join("bin").join(bin_name);
    assert!(staged_exe.is_file());
    assert_eq!(fs::read(&staged_exe)?, original_bin_bytes);

    // 4. Execute the staged binary outside target/ and self-verify the release bundle.
    assert_staged_exe_executes_and_verifies(&staged_exe, &install_dir, &report_a)?;
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn stage_release_bundle_rejects_invalid_inputs_and_supports_multiple_binaries()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDirGuard::new("stage-validation")?;
    let root = workspace_root()?;
    let root_license = root.join("LICENSE");
    let root_notices = root.join("THIRD_PARTY_NOTICES.txt");

    let bin_a = temp.path().join("forge.exe");
    let bin_b = temp.path().join("forge-run.exe");
    fs::write(&bin_a, b"MZ-FORGE-PRIMARY")?;
    fs::write(&bin_b, b"MZ-FORGE-RUNNER")?;

    let bad_license = temp.path().join("BAD_LICENSE");
    fs::write(&bad_license, b"Truncated license stub\n")?;
    let empty_notices = temp.path().join("EMPTY_NOTICES.txt");
    fs::write(&empty_notices, b"  \n")?;

    // 1. Truncated license rejected before creating output dir.
    let err_lic = stage_release_bundle(&StageReleaseSpec {
        binaries: vec![bin_a.clone()],
        output_dir: temp.path().join("out-bad-lic"),
        name: String::from("forge-pkg"),
        version: String::from("0.1.0"),
        license_file: bad_license,
        third_party_notices: root_notices.clone(),
        msix_publisher: None,
        msix_name: None,
        msix_display_name: None,
        with_sbom: false,
        sbom_workspace_root: None,
        sbom_deterministic_timestamp: None,
    })
    .err();
    assert_eq!(err_lic.map(|e| e.code()), Some(ERR_PACK_INVALID_ARGUMENT));
    assert!(!temp.path().join("out-bad-lic").exists());

    // 2. Empty notices rejected.
    let err_notices = stage_release_bundle(&StageReleaseSpec {
        binaries: vec![bin_a.clone()],
        output_dir: temp.path().join("out-empty-notices"),
        name: String::from("forge-pkg"),
        version: String::from("0.1.0"),
        license_file: root_license.clone(),
        third_party_notices: empty_notices,
        msix_publisher: None,
        msix_name: None,
        msix_display_name: None,
        with_sbom: false,
        sbom_workspace_root: None,
        sbom_deterministic_timestamp: None,
    })
    .err();
    assert_eq!(
        err_notices.map(|e| e.code()),
        Some(ERR_PACK_INVALID_ARGUMENT)
    );

    // 3. Unpaired --msix-publisher without --msix-name rejected.
    let err_msix_pair = stage_release_bundle(&StageReleaseSpec {
        binaries: vec![bin_a.clone()],
        output_dir: temp.path().join("out-unpaired-msix"),
        name: String::from("forge-pkg"),
        version: String::from("0.1.0"),
        license_file: root_license.clone(),
        third_party_notices: root_notices.clone(),
        msix_publisher: Some(String::from("CN=FORGE Project")),
        msix_name: None,
        msix_display_name: None,
        with_sbom: false,
        sbom_workspace_root: None,
        sbom_deterministic_timestamp: None,
    })
    .err();
    assert_eq!(
        err_msix_pair.map(|e| e.code()),
        Some(ERR_PACK_INVALID_ARGUMENT)
    );

    // 4. Duplicate binary filenames rejected.
    let dup_dir = temp.path().join("dup");
    fs::create_dir_all(&dup_dir)?;
    let dup_bin = dup_dir.join("forge.exe");
    fs::write(&dup_bin, b"MZ-DUP")?;
    let err_dup = stage_release_bundle(&StageReleaseSpec {
        binaries: vec![bin_a.clone(), dup_bin],
        output_dir: temp.path().join("out-dup"),
        name: String::from("forge-pkg"),
        version: String::from("0.1.0"),
        license_file: root_license.clone(),
        third_party_notices: root_notices.clone(),
        msix_publisher: None,
        msix_name: None,
        msix_display_name: None,
        with_sbom: false,
        sbom_workspace_root: None,
        sbom_deterministic_timestamp: None,
    })
    .err();
    assert_eq!(err_dup.map(|e| e.code()), Some(ERR_PACK_INVALID_ARGUMENT));

    // 5. Multiple distinct binaries without MSIX succeeds cleanly and self-verifies.
    let multi = stage_release_bundle(&StageReleaseSpec {
        binaries: vec![bin_a, bin_b],
        output_dir: temp.path().join("out-multi"),
        name: String::from("forge-suite"),
        version: String::from("0.1.0"),
        license_file: root_license,
        third_party_notices: root_notices,
        msix_publisher: None,
        msix_name: None,
        msix_display_name: None,
        with_sbom: false,
        sbom_workspace_root: None,
        sbom_deterministic_timestamp: None,
    })?;
    assert!(multi.verified);
    assert!(!multi.manifest_included);
    assert!(multi.manifest.is_none());
    assert_eq!(
        multi.staged_binaries,
        vec!["bin/forge-run.exe", "bin/forge.exe"]
    );
    assert_eq!(multi.verified_entry_count, 4);

    Ok(())
}
