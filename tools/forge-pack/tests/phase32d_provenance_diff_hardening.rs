//! Phase 32D integration tests: SLSA Provenance v1.0 generation/verification,
//! deterministic staged bundle diff, and path-traversal / Windows ADS hardening.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_foundation::{ForgeError, Result};
use forge_pack::{
    ERR_PACK_INVALID_ARGUMENT, ERR_PACK_VERIFICATION_FAILED, IN_TOTO_STATEMENT_TYPE,
    POLYFORM_SPDX_ID, ProvenanceRequest, SLSA_PROVENANCE_PREDICATE_TYPE, diff_staged_bundles,
    execute_command, format_bundle_diff_human, format_bundle_diff_json,
    generate_slsa_provenance_json, normalize_archive_path, parse_args, verify_slsa_provenance,
};
use serde_json::Value;

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self> {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forge_pack_p32d_{label}_{}_{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|err| {
            ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "failed to create temp test dir")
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

fn write_file(root: &Path, rel: &str, bytes: &[u8]) -> Result<()> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "failed to create parent dir")
                .with_source(err)
        })?;
    }
    fs::write(&full, bytes).map_err(|err| {
        ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "failed to write test file").with_source(err)
    })
}

fn populate_sample_staged_dir(root: &Path) -> Result<()> {
    write_file(root, "bin/forge.exe", b"MZ-FORGE-EXECUTABLE-V1")?;
    write_file(root, "docs/README.txt", b"FORGE deterministic bundle\n")?;
    write_file(root, "LICENSE", b"PolyForm Noncommercial License 1.0.0\n")?;
    write_file(
        root,
        "SBOM.spdx.json",
        br#"{"spdxVersion":"SPDX-2.3","name":"forge-0.1.0"}"#,
    )?;
    Ok(())
}

#[test]
fn slsa_provenance_generation_is_deterministic_and_links_sbom() -> Result<()> {
    let dir_a = TempDirGuard::new("prov_a")?;
    let dir_b = TempDirGuard::new("prov_b")?;
    populate_sample_staged_dir(dir_a.path())?;
    populate_sample_staged_dir(dir_b.path())?;

    let req_a = ProvenanceRequest::new(dir_a.path(), "cc4c12a9876543210abcdef1234567890abcdef0");
    let req_b = ProvenanceRequest::new(dir_b.path(), "CC4C12A9876543210ABCDEF1234567890ABCDEF0");

    let (stmt_a, json_a) = generate_slsa_provenance_json(&req_a)?;
    let (_stmt_b, json_b) = generate_slsa_provenance_json(&req_b)?;

    assert_eq!(
        json_a, json_b,
        "SLSA provenance JSON must be byte-for-byte deterministic across identical staged dirs"
    );
    assert_eq!(stmt_a.statement_type, IN_TOTO_STATEMENT_TYPE);
    assert_eq!(stmt_a.predicate_type, SLSA_PROVENANCE_PREDICATE_TYPE);
    assert_eq!(
        stmt_a
            .predicate
            .build_definition
            .external_parameters
            .license_spdx,
        POLYFORM_SPDX_ID
    );

    // Subjects are in strict deterministic lexicographical forward-slash order.
    let subject_names: Vec<&str> = stmt_a.subject.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        subject_names,
        vec![
            "LICENSE",
            "SBOM.spdx.json",
            "bin/forge.exe",
            "docs/README.txt"
        ]
    );

    // Linked SBOM appears in resolvedDependencies with matching SHA-256 digest.
    let sbom_subject = stmt_a
        .subject
        .iter()
        .find(|s| s.name == "SBOM.spdx.json")
        .ok_or_else(|| ForgeError::new(ERR_PACK_VERIFICATION_FAILED, "missing SBOM subject"))?;
    let sbom_dep = stmt_a
        .predicate
        .build_definition
        .resolved_dependencies
        .iter()
        .find(|d| d.name.as_deref() == Some("SBOM.spdx.json"))
        .ok_or_else(|| ForgeError::new(ERR_PACK_VERIFICATION_FAILED, "missing linked SBOM dep"))?;
    assert_eq!(
        sbom_dep.media_type.as_deref(),
        Some("application/spdx+json")
    );
    assert_eq!(
        sbom_dep.digest.get("sha256"),
        sbom_subject.digest.get("sha256")
    );

    let report = verify_slsa_provenance(dir_a.path(), &json_a)?;
    assert!(report.verified);
    assert_eq!(report.subject_count, 4);
    assert_eq!(report.verified_count, 4);
    assert_eq!(report.missing_files.len(), 0);
    assert_eq!(report.extra_files.len(), 0);
    assert_eq!(report.tampered_files.len(), 0);
    report.assert_verified()?;
    Ok(())
}

#[test]
fn slsa_provenance_detects_one_byte_tamper_missing_and_extra_files() -> Result<()> {
    let dir = TempDirGuard::new("prov_tamper")?;
    populate_sample_staged_dir(dir.path())?;

    let req = ProvenanceRequest::new(dir.path(), "deadbeef12345678");
    let (_stmt, json) = generate_slsa_provenance_json(&req)?;

    // 1. Flip 1 byte in bin/forge.exe.
    let exe_path = dir.path().join("bin/forge.exe");
    let mut exe_bytes = fs::read(&exe_path).map_err(|err| {
        ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "read exe failed").with_source(err)
    })?;
    exe_bytes[0] ^= 0x01;
    fs::write(&exe_path, &exe_bytes).map_err(|err| {
        ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "write tampered exe failed").with_source(err)
    })?;

    let tamper_report = verify_slsa_provenance(dir.path(), &json)?;
    assert!(!tamper_report.verified);
    assert_eq!(tamper_report.tampered_files.len(), 1);
    assert_eq!(tamper_report.tampered_files[0].path, "bin/forge.exe");
    assert_ne!(
        tamper_report.tampered_files[0].expected_sha256,
        tamper_report.tampered_files[0].actual_sha256
    );
    let err = tamper_report.assert_verified().err();
    assert_eq!(err.map(|e| e.code()), Some(ERR_PACK_VERIFICATION_FAILED));

    // Restore original byte.
    exe_bytes[0] ^= 0x01;
    fs::write(&exe_path, &exe_bytes).map_err(|err| {
        ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "restore exe failed").with_source(err)
    })?;

    // 2. Delete docs/README.txt (missing) and add rogue.dll (extra).
    fs::remove_file(dir.path().join("docs/README.txt")).map_err(|err| {
        ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "remove file failed").with_source(err)
    })?;
    write_file(dir.path(), "bin/rogue.dll", b"unattested-binary")?;

    let drift_report = verify_slsa_provenance(dir.path(), &json)?;
    assert!(!drift_report.verified);
    assert_eq!(drift_report.missing_files, vec!["docs/README.txt"]);
    assert_eq!(drift_report.extra_files, vec!["bin/rogue.dll"]);
    assert_eq!(drift_report.tampered_files.len(), 0);
    assert_eq!(drift_report.verified_count, 3);
    Ok(())
}

#[test]
fn path_hardening_rejects_traversal_drive_unc_and_windows_ads() -> Result<()> {
    let dir = TempDirGuard::new("prov_hardening")?;
    populate_sample_staged_dir(dir.path())?;

    let hostile_paths = [
        "../escape.txt",
        "bin/../../escape.txt",
        "..\\windows\\escape.txt",
        "C:\\Windows\\System32\\cmd.exe",
        "D:/evil.dll",
        "\\\\server\\share\\payload.exe",
        "//server/share/payload.exe",
        "file.txt:evil",
        "bin/forge.exe:Zone.Identifier:$DATA",
        "bad\0file.txt",
        "bad\nfile.txt",
        "/etc/passwd",
        "",
    ];

    let dummy_sha = "a".repeat(64);
    for hostile in hostile_paths {
        assert!(
            normalize_archive_path(hostile).is_err(),
            "normalize_archive_path must reject `{hostile:?}`"
        );

        let crafted_json = serde_json::json!({
            "_type": IN_TOTO_STATEMENT_TYPE,
            "subject": [
                {
                    "name": hostile,
                    "digest": { "sha256": dummy_sha }
                }
            ],
            "predicateType": SLSA_PROVENANCE_PREDICATE_TYPE,
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://example.test/v1",
                    "externalParameters": {
                        "repository": "https://github.com/eneshikmetkayim/forge",
                        "commitSha": "cc4c12a",
                        "licenseSpdx": POLYFORM_SPDX_ID
                    },
                    "internalParameters": {
                        "rustcVersion": "1.100.0",
                        "packVersion": "0.1.0"
                    },
                    "resolvedDependencies": []
                },
                "runDetails": {
                    "builder": { "id": "https://example.test/builder", "version": {} },
                    "metadata": { "invocationId": "test-inv" }
                }
            }
        })
        .to_string();

        let err = verify_slsa_provenance(dir.path(), &crafted_json).err();
        assert_eq!(
            err.map(|e| e.code()),
            Some(ERR_PACK_INVALID_ARGUMENT),
            "verify_slsa_provenance must reject hostile subject path `{hostile:?}`"
        );
    }

    Ok(())
}

#[test]
fn bundle_diff_computes_added_removed_modified_and_unchanged_deterministically() -> Result<()> {
    let before = TempDirGuard::new("diff_before")?;
    let after = TempDirGuard::new("diff_after")?;

    // Baseline bundle
    write_file(before.path(), "LICENSE", b"same-license")?;
    write_file(before.path(), "bin/forge.exe", b"OLD-BIN")?;
    write_file(before.path(), "docs/old.txt", b"deprecated")?;
    write_file(before.path(), "shrink.dat", b"1234567890")?;

    // Target bundle
    write_file(after.path(), "LICENSE", b"same-license")?;
    write_file(after.path(), "bin/forge.exe", b"NEW-BIGGER-BIN")?;
    write_file(after.path(), "docs/new.txt", b"fresh-doc")?;
    write_file(after.path(), "shrink.dat", b"1234")?;

    let identical_report = diff_staged_bundles(before.path(), before.path())?;
    assert!(identical_report.identical);
    assert_eq!(identical_report.unchanged_count, 4);
    assert_eq!(identical_report.added.len(), 0);
    assert_eq!(identical_report.removed.len(), 0);
    assert_eq!(identical_report.modified.len(), 0);

    let diff = diff_staged_bundles(before.path(), after.path())?;
    assert!(!diff.identical);
    assert_eq!(diff.unchanged_count, 1);
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].path, "docs/new.txt");
    assert_eq!(diff.added[0].size_bytes, 9);

    assert_eq!(diff.removed.len(), 1);
    assert_eq!(diff.removed[0].path, "docs/old.txt");
    assert_eq!(diff.removed[0].size_bytes, 10);

    assert_eq!(diff.modified.len(), 2);
    assert_eq!(diff.modified[0].path, "bin/forge.exe");
    assert_eq!(diff.modified[0].byte_delta, 7);
    assert_ne!(
        diff.modified[0].before_sha256,
        diff.modified[0].after_sha256
    );
    assert_eq!(diff.modified[1].path, "shrink.dat");
    assert_eq!(diff.modified[1].byte_delta, -6);

    let human = format_bundle_diff_human(&diff);
    assert!(human.contains("+1 added, -1 removed, ~2 modified, =1 unchanged"));
    assert!(human.contains("+ docs/new.txt"));
    assert!(human.contains("- docs/old.txt"));
    assert!(human.contains("~ bin/forge.exe (+7 bytes"));
    assert!(human.contains("~ shrink.dat (-6 bytes"));

    let json_text = format_bundle_diff_json(&diff)?;
    let parsed: Value = serde_json::from_str(&json_text).map_err(|err| {
        ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "invalid diff JSON").with_source(err)
    })?;
    assert_eq!(parsed["identical"], false);
    assert_eq!(parsed["unchanged_count"], 1);
    assert_eq!(parsed["modified"][0]["byte_delta"], 7);
    assert_eq!(parsed["modified"][1]["byte_delta"], -6);
    Ok(())
}

#[test]
fn cli_provenance_and_diff_subcommands_work_and_preserve_existing_commands() -> Result<()> {
    let staged_v1 = TempDirGuard::new("cli_v1")?;
    let staged_v2 = TempDirGuard::new("cli_v2")?;
    let out_dir = TempDirGuard::new("cli_out")?;
    populate_sample_staged_dir(staged_v1.path())?;
    populate_sample_staged_dir(staged_v2.path())?;
    write_file(staged_v2.path(), "extra.txt", b"v2-only")?;

    let prov_path = out_dir.path().join("bundle.provenance.json");

    // Generate provenance via CLI.
    let gen_cmd = parse_args([
        "provenance",
        "--dir",
        &staged_v1.path().display().to_string(),
        "--commit",
        "cc4c12a000000000",
        "--output",
        &prov_path.display().to_string(),
        "--json",
    ])?;
    let gen_out = execute_command(gen_cmd)?;
    assert_eq!(gen_out.exit_code, 0);
    let gen_json: Value = serde_json::from_str(&gen_out.stdout).map_err(|err| {
        ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "invalid provenance CLI json").with_source(err)
    })?;
    assert_eq!(gen_json["subject_count"], 4);

    // Verify clean staged_v1 -> exit_code 0.
    let verify_ok_cmd = parse_args([
        "provenance",
        "--dir",
        &staged_v1.path().display().to_string(),
        "--verify",
        &prov_path.display().to_string(),
        "--json",
    ])?;
    let verify_ok_out = execute_command(verify_ok_cmd)?;
    assert_eq!(verify_ok_out.exit_code, 0);
    let verify_ok_json: Value = serde_json::from_str(&verify_ok_out.stdout).map_err(|err| {
        ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "invalid verify json").with_source(err)
    })?;
    assert_eq!(verify_ok_json["verified"], true);

    // Verify staged_v2 (contains extra.txt) -> exit_code 1.
    let verify_fail_cmd = parse_args([
        "provenance",
        "--dir",
        &staged_v2.path().display().to_string(),
        "--verify",
        &prov_path.display().to_string(),
        "--json",
    ])?;
    let verify_fail_out = execute_command(verify_fail_cmd)?;
    assert_eq!(verify_fail_out.exit_code, 1);
    let verify_fail_json: Value = serde_json::from_str(&verify_fail_out.stdout).map_err(|err| {
        ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "invalid verify fail json").with_source(err)
    })?;
    assert_eq!(verify_fail_json["verified"], false);
    assert_eq!(verify_fail_json["extra_files"][0], "extra.txt");

    // Diff via CLI.
    let diff_cmd = parse_args([
        "diff",
        "--before",
        &staged_v1.path().display().to_string(),
        "--after",
        &staged_v2.path().display().to_string(),
        "--json",
    ])?;
    let diff_out = execute_command(diff_cmd)?;
    assert_eq!(diff_out.exit_code, 0);
    let diff_json: Value = serde_json::from_str(&diff_out.stdout).map_err(|err| {
        ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "invalid diff CLI json").with_source(err)
    })?;
    assert_eq!(diff_json["added"][0]["path"], "extra.txt");
    assert_eq!(diff_json["unchanged_count"], 4);

    // Existing CLI help/version preserved.
    let help_out = execute_command(parse_args(["--help"])?)?;
    assert_eq!(help_out.exit_code, 0);
    assert!(help_out.stdout.contains("forge-pack bundle"));
    assert!(help_out.stdout.contains("forge-pack sbom"));
    assert!(help_out.stdout.contains("forge-pack provenance"));
    assert!(help_out.stdout.contains("forge-pack diff"));
    Ok(())
}
