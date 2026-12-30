//! CLI argument parser and command dispatcher for the `forge-pack` binary.

use core::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use forge_foundation::{ForgeError, Result};
use serde::Serialize;

use crate::bundle::{
    PortableBundleSpec, StageReleaseSpec, create_portable_bundle, extract_portable_bundle,
    stage_release_bundle, verify_portable_bundle, verify_staged_bundle,
};
use crate::diff::{diff_staged_bundles, format_bundle_diff_human, format_bundle_diff_json};
use crate::manifest::{
    DEFAULT_MIN_WINDOWS_11_VERSION, MsixManifestSpec, generate_appx_manifest,
    validate_appx_manifest,
};
use crate::provenance::{
    DEFAULT_BUILDER_ID, DEFAULT_REPO_URI, ProvenanceRequest, generate_slsa_provenance_json,
    verify_slsa_provenance,
};
use crate::sbom::{
    DEFAULT_DETERMINISTIC_TIMESTAMP, POLYFORM_SPDX_ID, SbomOptions, generate_spdx_sbom_json,
};
use crate::tar_archive::{
    DEFAULT_MAX_EXTRACT_BYTES, DEFAULT_MAX_EXTRACT_FILES, TarExtractLimits, extract_tar_hardened,
    pack_reproducible_tar,
};
use crate::{ERR_PACK_INVALID_ARGUMENT, ERR_PACK_IO};

/// Parsed arguments for `forge-pack bundle`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleArgs {
    /// Input directory to package.
    pub input: PathBuf,
    /// Output directory for `<name>-<version>.zip` and `SHA256SUMS.txt`.
    pub output: PathBuf,
    /// Package name.
    pub name: String,
    /// Package semantic version.
    pub version: String,
    /// Optional path to `LICENSE` file to validate and stage at bundle root.
    pub license_file: Option<PathBuf>,
    /// Optional path to `THIRD_PARTY_NOTICES.txt` to validate and stage at bundle root.
    pub third_party_notices: Option<PathBuf>,
    /// Require a validated `LICENSE` or `LICENSE.txt` in the final bundle before sealing.
    pub require_license: bool,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed arguments for `forge-pack verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyArgs {
    /// Path to the portable `.zip` bundle (or staged bundle directory when `checksums` is omitted).
    pub bundle: PathBuf,
    /// Optional path to `SHA256SUMS.txt` (required for `.zip` bundles; omitted for directory verification).
    pub checksums: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed arguments for `forge-pack sbom`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbomArgs {
    /// Cargo workspace root containing `Cargo.lock` (defaults to `.`).
    pub workspace_root: PathBuf,
    /// Optional output path for `sbom.spdx.json` (prints SPDX 2.3 JSON to stdout when omitted).
    pub out: Option<PathBuf>,
    /// Deterministic ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub deterministic_timestamp: String,
    /// Emit machine-readable JSON summary when `--out` is used.
    pub json: bool,
}

/// Parsed arguments for `forge-pack extract`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractArgs {
    /// Path to the portable `.zip` bundle.
    pub bundle: PathBuf,
    /// Path to `SHA256SUMS.txt`.
    pub checksums: PathBuf,
    /// Destination directory where verified payload files are unpacked.
    pub output: PathBuf,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed arguments for `forge-pack manifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestArgs {
    /// Identity `Name`.
    pub name: String,
    /// Identity `Publisher` (`CN=...`).
    pub publisher: String,
    /// Strict 4-part MSIX `Version`.
    pub version: String,
    /// Package-relative `.exe` path.
    pub executable: String,
    /// Application `DisplayName`.
    pub display_name: String,
    /// Output path for `AppxManifest.xml`.
    pub output: PathBuf,
    /// Optional minimum Windows 11 OS version (defaults to `10.0.22000.0`).
    pub min_version: String,
    /// Include `<rescap:Capability Name="runFullTrust" />` (defaults to `true`).
    pub run_full_trust: bool,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed arguments for `forge-pack stage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageArgs {
    /// One or more executable binary paths staged into `bin/<exe>`.
    pub binaries: Vec<PathBuf>,
    /// Output directory for `<name>-<version>.zip` and `SHA256SUMS.txt`.
    pub output_dir: PathBuf,
    /// Release bundle package name.
    pub name: String,
    /// Release semantic version (e.g. `0.1.0`).
    pub version: String,
    /// Authoritative `LICENSE` file path.
    pub license_file: PathBuf,
    /// Non-empty `THIRD_PARTY_NOTICES.txt` file path.
    pub third_party_notices: PathBuf,
    /// Optional MSIX `Publisher` (`CN=...`); paired with `msix_name`.
    pub msix_publisher: Option<String>,
    /// Optional MSIX `Identity Name`; paired with `msix_publisher`.
    pub msix_name: Option<String>,
    /// Optional MSIX `DisplayName` (defaults to `name`).
    pub msix_display_name: Option<String>,
    /// Generate SPDX 2.3 `sbom.spdx.json` inside the staged bundle and write sorted `SHA256SUMS.txt`.
    pub with_sbom: bool,
    /// Optional workspace root used for SPDX SBOM generation when `with_sbom` is `true`.
    pub sbom_workspace_root: Option<PathBuf>,
    /// Optional deterministic UTC timestamp for SPDX SBOM generation.
    pub sbom_deterministic_timestamp: Option<String>,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed arguments for `forge-pack provenance`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceArgs {
    /// Staged bundle directory to attest or verify.
    pub dir: PathBuf,
    /// Optional output path for generated SLSA Provenance v1.0 JSON (prints to stdout when omitted).
    pub output: Option<PathBuf>,
    /// Git commit SHA (required when generating provenance, ignored during `--verify`).
    pub commit: Option<String>,
    /// Optional path to an existing SLSA Provenance v1.0 JSON file to verify against `dir`.
    pub verify: Option<PathBuf>,
    /// Canonical repository URI (defaults to FORGE repository).
    pub repo_uri: String,
    /// SLSA builder identifier URI.
    pub builder_id: String,
    /// Rust compiler version string.
    pub rustc_version: String,
    /// SPDX license identifier (defaults to `PolyForm-Noncommercial-1.0.0`).
    pub license_spdx: String,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed arguments for `forge-pack diff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffArgs {
    /// Baseline staged bundle directory.
    pub before: PathBuf,
    /// Target staged bundle directory.
    pub after: PathBuf,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed arguments for `forge-pack tar`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarArgs {
    /// Source directory to archive into a reproducible POSIX USTAR `.tar` file.
    pub input: PathBuf,
    /// Destination `.tar` archive path.
    pub output: PathBuf,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed arguments for `forge-pack untar`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntarArgs {
    /// Input `.tar` archive path to validate and extract.
    pub archive: PathBuf,
    /// Destination directory where verified contents are extracted.
    pub output: PathBuf,
    /// Maximum number of regular files permitted during extraction.
    pub max_files: usize,
    /// Maximum cumulative payload bytes permitted during extraction.
    pub max_total_bytes: u64,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed `forge-pack` CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Print CLI help usage text.
    Help,
    /// Print `forge-pack` version.
    Version,
    /// Create a deterministic portable ZIP bundle + `SHA256SUMS.txt`.
    Bundle(BundleArgs),
    /// Stage binaries, validated license/notices, optional `AppxManifest.xml` / SBOM, seal, and verify.
    Stage(StageArgs),
    /// Verify a portable ZIP bundle or staged bundle directory against `SHA256SUMS.txt`.
    Verify(VerifyArgs),
    /// Verify and extract a portable ZIP bundle into a target directory.
    Extract(ExtractArgs),
    /// Generate and validate a Windows 11 `AppxManifest.xml`.
    Manifest(ManifestArgs),
    /// Generate a deterministic SPDX 2.3 JSON SBOM from `Cargo.lock` and workspace notices.
    Sbom(SbomArgs),
    /// Generate or verify a deterministic SLSA Provenance v1.0 attestation for a staged bundle.
    Provenance(ProvenanceArgs),
    /// Diff two staged bundle directories deterministically.
    Diff(DiffArgs),
    /// Create a reproducible POSIX USTAR `.tar` archive from a directory.
    Tar(TarArgs),
    /// Validate and extract a POSIX USTAR `.tar` archive under hardened security limits.
    Untar(UntarArgs),
}

/// Rendered output and exit code from [`execute_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOutput {
    /// Text written to stdout.
    pub stdout: String,
    /// Process exit code (`0` on success).
    pub exit_code: i32,
}

#[derive(Debug, Serialize)]
struct SbomWriteCliReport {
    output_path: String,
    spdx_version: String,
    document_name: String,
    package_count: usize,
    relationship_count: usize,
    created: String,
}

#[derive(Debug, Serialize)]
struct ProvenanceWriteCliReport {
    output_path: String,
    statement_type: String,
    predicate_type: String,
    subject_count: usize,
    invocation_id: String,
}

#[derive(Debug, Serialize)]
struct ManifestCliReport {
    output_path: String,
    name: String,
    publisher: String,
    version: String,
    processor_architecture: String,
    target_device_family: String,
    min_version: String,
    executable: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry_point: Option<String>,
    run_full_trust: bool,
    valid: bool,
}

/// Parses `forge-pack` command-line arguments (excluding `argv[0]`).
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] on unknown subcommands, missing required flags,
/// or unrecognized options.
pub fn parse_args<I, S>(args: I) -> Result<CliCommand>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let items: Vec<String> = args.into_iter().map(Into::into).collect();
    let Some(first) = items.first().map(String::as_str) else {
        return Ok(CliCommand::Help);
    };

    match first {
        "-h" | "--help" | "help" => Ok(CliCommand::Help),
        "-V" | "--version" | "version" => Ok(CliCommand::Version),
        "bundle" => parse_bundle_args(&items[1..]),
        "stage" => parse_stage_args(&items[1..]),
        "verify" => parse_verify_args(&items[1..]),
        "extract" => parse_extract_args(&items[1..]),
        "manifest" => parse_manifest_args(&items[1..]),
        "sbom" => parse_sbom_args(&items[1..]),
        "provenance" => parse_provenance_args(&items[1..]),
        "diff" => parse_diff_args(&items[1..]),
        "tar" => parse_tar_args(&items[1..]),
        "untar" => parse_untar_args(&items[1..]),
        other => Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "unknown subcommand `{other}` (expected `bundle`, `stage`, `verify`, `extract`, `manifest`, `sbom`, `provenance`, `diff`, `tar`, or `untar`)"
            ),
        )),
    }
}

/// Executes a parsed [`CliCommand`] and returns its rendered [`CliOutput`].
///
/// # Errors
///
/// Propagates structured packaging, verification, manifest, or I/O errors.
pub fn execute_command(command: CliCommand) -> Result<CliOutput> {
    match command {
        CliCommand::Help => Ok(CliOutput {
            stdout: help_text(),
            exit_code: 0,
        }),
        CliCommand::Version => Ok(CliOutput {
            stdout: format!("forge-pack {}\n", env!("CARGO_PKG_VERSION")),
            exit_code: 0,
        }),
        CliCommand::Bundle(args) => execute_bundle(args),
        CliCommand::Stage(args) => execute_stage(args),
        CliCommand::Verify(args) => execute_verify(&args),
        CliCommand::Extract(args) => execute_extract(&args),
        CliCommand::Manifest(args) => execute_manifest(args),
        CliCommand::Sbom(args) => execute_sbom(&args),
        CliCommand::Provenance(args) => execute_provenance(&args),
        CliCommand::Diff(args) => execute_diff(&args),
        CliCommand::Tar(args) => execute_tar(&args),
        CliCommand::Untar(args) => execute_untar(&args),
    }
}

fn execute_bundle(args: BundleArgs) -> Result<CliOutput> {
    let spec = PortableBundleSpec {
        input_dir: args.input,
        output_dir: args.output,
        name: args.name,
        version: args.version,
        license_file: args.license_file,
        third_party_notices: args.third_party_notices,
        require_license: args.require_license,
    };
    let report = create_portable_bundle(&spec)?;
    let stdout = if args.json {
        serialize_json(&report)?
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "Created portable bundle: {}", report.bundle_path);
        let _ = writeln!(out, "Checksums manifest:      {}", report.checksums_path);
        let _ = writeln!(out, "Archive SHA-256:         {}", report.bundle_sha256);
        let _ = writeln!(out, "Entries packaged:        {}", report.entries.len());
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn execute_stage(args: StageArgs) -> Result<CliOutput> {
    let spec = StageReleaseSpec {
        binaries: args.binaries,
        output_dir: args.output_dir,
        name: args.name,
        version: args.version,
        license_file: args.license_file,
        third_party_notices: args.third_party_notices,
        msix_publisher: args.msix_publisher,
        msix_name: args.msix_name,
        msix_display_name: args.msix_display_name,
        with_sbom: args.with_sbom,
        sbom_workspace_root: args.sbom_workspace_root,
        sbom_deterministic_timestamp: args.sbom_deterministic_timestamp,
    };
    let report = stage_release_bundle(&spec)?;
    let stdout = if args.json {
        serialize_json(&report)?
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "Staged release bundle:   {}", report.bundle_path);
        let _ = writeln!(out, "Checksums manifest:      {}", report.checksums_path);
        let _ = writeln!(out, "Archive SHA-256:         {}", report.bundle_sha256);
        let _ = writeln!(
            out,
            "Binaries staged:         {}",
            report.staged_binaries.len()
        );
        let _ = writeln!(out, "AppxManifest included:   {}", report.manifest_included);
        let _ = writeln!(out, "SPDX SBOM included:      {}", report.sbom_included);
        if let Some(count) = report.sbom_package_count {
            let _ = writeln!(out, "SBOM packages:           {count}");
        }
        if let Some(dir) = &report.staged_bundle_dir {
            let _ = writeln!(out, "Staged directory:        {dir}");
        }
        let _ = writeln!(
            out,
            "Self-verified entries:   {}",
            report.verified_entry_count
        );
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn execute_verify(args: &VerifyArgs) -> Result<CliOutput> {
    if let Some(checksums) = &args.checksums {
        let report = verify_portable_bundle(&args.bundle, checksums)?;
        let stdout = if args.json {
            serialize_json(&report)?
        } else {
            let mut out = String::new();
            let _ = writeln!(out, "Verified bundle:  {}", report.bundle_path);
            let _ = writeln!(out, "Archive SHA-256:  {}", report.bundle_sha256);
            let _ = writeln!(out, "Entries verified: {}", report.verified_entry_count);
            out
        };
        return Ok(CliOutput {
            stdout,
            exit_code: 0,
        });
    }

    let report = verify_staged_bundle(&args.bundle)?;
    let stdout = if args.json {
        serialize_json(&report)?
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "Verified staged directory: {}", report.bundle_dir);
        let _ = writeln!(out, "Checksums manifest:        {}", report.checksums_path);
        let _ = writeln!(
            out,
            "Files verified:            {}",
            report.verified_file_count
        );
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn execute_sbom(args: &SbomArgs) -> Result<CliOutput> {
    let options = SbomOptions::with_timestamp(&args.deterministic_timestamp);
    let (doc, json) = generate_spdx_sbom_json(&args.workspace_root, &options)?;
    let Some(out_path) = &args.out else {
        return Ok(CliOutput {
            stdout: json,
            exit_code: 0,
        });
    };

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to create directory `{}`", parent.display()),
            )
            .with_source(err)
        })?;
    }
    fs::write(out_path, json.as_bytes()).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to write SPDX SBOM `{}`", out_path.display()),
        )
        .with_source(err)
    })?;

    let cli_report = SbomWriteCliReport {
        output_path: out_path.display().to_string(),
        spdx_version: doc.spdx_version,
        document_name: doc.name,
        package_count: doc.packages.len(),
        relationship_count: doc.relationships.len(),
        created: doc.creation_info.created,
    };
    let stdout = if args.json {
        serialize_json(&cli_report)?
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "Generated SPDX 2.3 SBOM: {}", cli_report.output_path);
        let _ = writeln!(out, "Document:                {}", cli_report.document_name);
        let _ = writeln!(out, "Packages:                {}", cli_report.package_count);
        let _ = writeln!(
            out,
            "Relationships:           {}",
            cli_report.relationship_count
        );
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn execute_provenance(args: &ProvenanceArgs) -> Result<CliOutput> {
    if let Some(verify_path) = &args.verify {
        return execute_provenance_verify(args, verify_path);
    }
    execute_provenance_generate(args)
}

fn execute_provenance_verify(
    args: &ProvenanceArgs,
    verify_path: &std::path::Path,
) -> Result<CliOutput> {
    let json_text = fs::read_to_string(verify_path).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!(
                "failed to read SLSA provenance file `{}`",
                verify_path.display()
            ),
        )
        .with_source(err)
    })?;
    let report = verify_slsa_provenance(&args.dir, &json_text)?;
    let exit_code = i32::from(!report.verified);
    let stdout = if args.json {
        serialize_json(&report)?
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "Provenance verified: {}", report.verified);
        let _ = writeln!(out, "Staged directory:    {}", report.staged_dir);
        let _ = writeln!(
            out,
            "Subjects verified:   {}/{}",
            report.verified_count, report.subject_count
        );
        if !report.missing_files.is_empty() {
            let _ = writeln!(out, "Missing files:       {}", report.missing_files.len());
        }
        if !report.extra_files.is_empty() {
            let _ = writeln!(out, "Extra files:         {}", report.extra_files.len());
        }
        if !report.tampered_files.is_empty() {
            let _ = writeln!(out, "Tampered files:      {}", report.tampered_files.len());
        }
        out
    };
    Ok(CliOutput { stdout, exit_code })
}

fn execute_provenance_generate(args: &ProvenanceArgs) -> Result<CliOutput> {
    let commit_sha = args.commit.clone().ok_or_else(|| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "missing required flag `--commit` for `forge-pack provenance` (or pass `--verify <file>`)",
        )
    })?;

    let request = ProvenanceRequest {
        staged_dir: args.dir.clone(),
        repo_uri: args.repo_uri.clone(),
        commit_sha,
        builder_id: args.builder_id.clone(),
        rustc_version: args.rustc_version.clone(),
        license_spdx: args.license_spdx.clone(),
    };
    let (statement, json) = generate_slsa_provenance_json(&request)?;

    let Some(out_path) = &args.output else {
        return Ok(CliOutput {
            stdout: json,
            exit_code: 0,
        });
    };

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to create directory `{}`", parent.display()),
            )
            .with_source(err)
        })?;
    }
    fs::write(out_path, json.as_bytes()).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to write SLSA provenance `{}`", out_path.display()),
        )
        .with_source(err)
    })?;

    let cli_report = ProvenanceWriteCliReport {
        output_path: out_path.display().to_string(),
        statement_type: statement.statement_type,
        predicate_type: statement.predicate_type,
        subject_count: statement.subject.len(),
        invocation_id: statement.predicate.run_details.metadata.invocation_id,
    };
    let stdout = if args.json {
        serialize_json(&cli_report)?
    } else {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Generated SLSA Provenance v1.0: {}",
            cli_report.output_path
        );
        let _ = writeln!(
            out,
            "Subjects attested:              {}",
            cli_report.subject_count
        );
        let _ = writeln!(
            out,
            "Invocation ID:                  {}",
            cli_report.invocation_id
        );
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn execute_diff(args: &DiffArgs) -> Result<CliOutput> {
    let report = diff_staged_bundles(&args.before, &args.after)?;
    let stdout = if args.json {
        format_bundle_diff_json(&report)?
    } else {
        format_bundle_diff_human(&report)
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn execute_tar(args: &TarArgs) -> Result<CliOutput> {
    let summary = pack_reproducible_tar(&args.input, &args.output)?;
    let stdout = if args.json {
        serialize_json(&summary)?
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "Created reproducible tar: {}", summary.output_path);
        let _ = writeln!(out, "Source directory:         {}", summary.source_dir);
        let _ = writeln!(out, "Files archived:           {}", summary.file_count);
        let _ = writeln!(out, "Archive bytes:            {}", summary.archive_bytes);
        let _ = writeln!(out, "Archive SHA-256:          {}", summary.archive_sha256);
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn execute_untar(args: &UntarArgs) -> Result<CliOutput> {
    let limits = TarExtractLimits::new(args.max_files, args.max_total_bytes);
    let summary = extract_tar_hardened(&args.archive, &args.output, limits)?;
    let stdout = if args.json {
        serialize_json(&summary)?
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "Extracted verified tar:   {}", summary.archive_path);
        let _ = writeln!(out, "Destination directory:    {}", summary.dest_dir);
        let _ = writeln!(
            out,
            "Files extracted:          {}",
            summary.extracted_files.len()
        );
        let _ = writeln!(
            out,
            "Total bytes extracted:    {}",
            summary.total_bytes_extracted
        );
        let _ = writeln!(out, "Archive SHA-256:          {}", summary.archive_sha256);
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn execute_extract(args: &ExtractArgs) -> Result<CliOutput> {
    let report = extract_portable_bundle(&args.bundle, &args.checksums, &args.output)?;
    let stdout = if args.json {
        serialize_json(&report)?
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "Extracted bundle: {}", report.bundle_path);
        let _ = writeln!(out, "Output directory: {}", report.output_dir);
        let _ = writeln!(out, "Archive SHA-256:  {}", report.bundle_sha256);
        let _ = writeln!(out, "Files extracted:  {}", report.extracted_files.len());
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn execute_manifest(args: ManifestArgs) -> Result<CliOutput> {
    let mut spec = MsixManifestSpec::new_windows11_x64(
        args.name,
        args.publisher,
        args.version,
        args.executable,
        args.display_name,
    );
    spec.min_version = args.min_version;
    spec.run_full_trust = args.run_full_trust;

    let xml = generate_appx_manifest(&spec)?;
    let validated = validate_appx_manifest(&xml)?;

    if let Some(parent) = args.output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to create directory `{}`", parent.display()),
            )
            .with_source(err)
        })?;
    }
    fs::write(&args.output, xml.as_bytes()).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to write AppxManifest `{}`", args.output.display()),
        )
        .with_source(err)
    })?;

    let cli_report = ManifestCliReport {
        output_path: args.output.display().to_string(),
        name: validated.name,
        publisher: validated.publisher,
        version: validated.version,
        processor_architecture: validated.processor_architecture,
        target_device_family: validated.target_device_family,
        min_version: validated.min_version,
        executable: validated.executable,
        entry_point: validated.entry_point,
        run_full_trust: validated.run_full_trust,
        valid: validated.valid,
    };
    let stdout = if args.json {
        serialize_json(&cli_report)?
    } else {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Generated AppxManifest.xml: {}",
            cli_report.output_path
        );
        let _ = writeln!(
            out,
            "Identity: {} v{} ({})",
            cli_report.name, cli_report.version, cli_report.processor_architecture
        );
        let _ = writeln!(out, "Publisher: {}", cli_report.publisher);
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn parse_bundle_args(args: &[String]) -> Result<CliCommand> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut license_file: Option<PathBuf> = None;
    let mut third_party_notices: Option<PathBuf> = None;
    let mut require_license = false;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--input" => input = Some(PathBuf::from(take_value(args, &mut i, "--input")?)),
            "--output" => output = Some(PathBuf::from(take_value(args, &mut i, "--output")?)),
            "--name" => name = Some(take_value(args, &mut i, "--name")?),
            "--version" => version = Some(take_value(args, &mut i, "--version")?),
            "--license-file" => {
                license_file = Some(PathBuf::from(take_value(args, &mut i, "--license-file")?));
            }
            "--third-party-notices" => {
                third_party_notices = Some(PathBuf::from(take_value(
                    args,
                    &mut i,
                    "--third-party-notices",
                )?));
            }
            "--require-license" => require_license = true,
            "--json" => json = true,
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack bundle`"),
                ));
            }
        }
        i += 1;
    }

    Ok(CliCommand::Bundle(BundleArgs {
        input: require_flag(input, "--input", "bundle")?,
        output: require_flag(output, "--output", "bundle")?,
        name: require_flag(name, "--name", "bundle")?,
        version: require_flag(version, "--version", "bundle")?,
        license_file,
        third_party_notices,
        require_license,
        json,
    }))
}

fn parse_stage_args(args: &[String]) -> Result<CliCommand> {
    let mut binaries: Vec<PathBuf> = Vec::new();
    let mut output_dir: Option<PathBuf> = None;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut license_file: Option<PathBuf> = None;
    let mut third_party_notices: Option<PathBuf> = None;
    let mut msix_publisher: Option<String> = None;
    let mut msix_name: Option<String> = None;
    let mut msix_display_name: Option<String> = None;
    let mut with_sbom = false;
    let mut sbom_workspace_root: Option<PathBuf> = None;
    let mut sbom_deterministic_timestamp: Option<String> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--binary" => binaries.push(PathBuf::from(take_value(args, &mut i, "--binary")?)),
            "--output-dir" | "--output" => {
                output_dir = Some(PathBuf::from(take_value(args, &mut i, "--output-dir")?));
            }
            "--name" => name = Some(take_value(args, &mut i, "--name")?),
            "--version" => version = Some(take_value(args, &mut i, "--version")?),
            "--license-file" => {
                license_file = Some(PathBuf::from(take_value(args, &mut i, "--license-file")?));
            }
            "--third-party-notices" => {
                third_party_notices = Some(PathBuf::from(take_value(
                    args,
                    &mut i,
                    "--third-party-notices",
                )?));
            }
            "--msix-publisher" => {
                msix_publisher = Some(take_value(args, &mut i, "--msix-publisher")?);
            }
            "--msix-name" => msix_name = Some(take_value(args, &mut i, "--msix-name")?),
            "--msix-display-name" => {
                msix_display_name = Some(take_value(args, &mut i, "--msix-display-name")?);
            }
            "--with-sbom" => with_sbom = true,
            "--sbom-workspace" => {
                sbom_workspace_root =
                    Some(PathBuf::from(take_value(args, &mut i, "--sbom-workspace")?));
            }
            "--deterministic-timestamp" => {
                sbom_deterministic_timestamp =
                    Some(take_value(args, &mut i, "--deterministic-timestamp")?);
            }
            "--json" => json = true,
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack stage`"),
                ));
            }
        }
        i += 1;
    }

    if binaries.is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "missing required flag `--binary` for `forge-pack stage`",
        ));
    }

    Ok(CliCommand::Stage(StageArgs {
        binaries,
        output_dir: require_flag(output_dir, "--output-dir", "stage")?,
        name: require_flag(name, "--name", "stage")?,
        version: require_flag(version, "--version", "stage")?,
        license_file: require_flag(license_file, "--license-file", "stage")?,
        third_party_notices: require_flag(third_party_notices, "--third-party-notices", "stage")?,
        msix_publisher,
        msix_name,
        msix_display_name,
        with_sbom,
        sbom_workspace_root,
        sbom_deterministic_timestamp,
        json,
    }))
}

fn parse_verify_args(args: &[String]) -> Result<CliCommand> {
    let mut bundle: Option<PathBuf> = None;
    let mut dir: Option<PathBuf> = None;
    let mut checksums: Option<PathBuf> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--bundle" => bundle = Some(PathBuf::from(take_value(args, &mut i, "--bundle")?)),
            "--dir" => dir = Some(PathBuf::from(take_value(args, &mut i, "--dir")?)),
            "--checksums" => {
                checksums = Some(PathBuf::from(take_value(args, &mut i, "--checksums")?));
            }
            "--json" => json = true,
            other if !other.starts_with('-') && dir.is_none() && bundle.is_none() => {
                dir = Some(PathBuf::from(other));
            }
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack verify`"),
                ));
            }
        }
        i += 1;
    }

    if let Some(bundle_dir) = dir {
        if bundle.is_some() || checksums.is_some() {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                "`--dir` (or positional bundle directory) cannot be combined with `--bundle`/`--checksums`",
            ));
        }
        return Ok(CliCommand::Verify(VerifyArgs {
            bundle: bundle_dir,
            checksums: None,
            json,
        }));
    }

    let bundle_path = require_flag(bundle, "--bundle", "verify")?;
    if checksums.is_none() && !bundle_path.is_dir() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "missing required flag `--checksums` for `forge-pack verify` (or pass `--dir <bundle_dir>` for directory verification)",
        ));
    }

    Ok(CliCommand::Verify(VerifyArgs {
        bundle: bundle_path,
        checksums,
        json,
    }))
}

fn parse_sbom_args(args: &[String]) -> Result<CliCommand> {
    let mut workspace_root: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut deterministic_timestamp = String::from(DEFAULT_DETERMINISTIC_TIMESTAMP);
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--out" | "--output" => {
                out = Some(PathBuf::from(take_value(args, &mut i, "--out")?));
            }
            "--workspace" | "--workspace-root" => {
                workspace_root = Some(PathBuf::from(take_value(args, &mut i, "--workspace")?));
            }
            "--deterministic-timestamp" => {
                deterministic_timestamp = take_value(args, &mut i, "--deterministic-timestamp")?;
            }
            "--json" => json = true,
            other if !other.starts_with('-') && workspace_root.is_none() => {
                workspace_root = Some(PathBuf::from(other));
            }
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack sbom`"),
                ));
            }
        }
        i += 1;
    }

    Ok(CliCommand::Sbom(SbomArgs {
        workspace_root: workspace_root.unwrap_or_else(|| PathBuf::from(".")),
        out,
        deterministic_timestamp,
        json,
    }))
}

fn parse_extract_args(args: &[String]) -> Result<CliCommand> {
    let mut bundle: Option<PathBuf> = None;
    let mut checksums: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--bundle" => bundle = Some(PathBuf::from(take_value(args, &mut i, "--bundle")?)),
            "--checksums" => {
                checksums = Some(PathBuf::from(take_value(args, &mut i, "--checksums")?));
            }
            "--output" => output = Some(PathBuf::from(take_value(args, &mut i, "--output")?)),
            "--json" => json = true,
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack extract`"),
                ));
            }
        }
        i += 1;
    }

    Ok(CliCommand::Extract(ExtractArgs {
        bundle: require_flag(bundle, "--bundle", "extract")?,
        checksums: require_flag(checksums, "--checksums", "extract")?,
        output: require_flag(output, "--output", "extract")?,
        json,
    }))
}

fn parse_manifest_args(args: &[String]) -> Result<CliCommand> {
    let mut name: Option<String> = None;
    let mut publisher: Option<String> = None;
    let mut version: Option<String> = None;
    let mut executable: Option<String> = None;
    let mut display_name: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut min_version = String::from(DEFAULT_MIN_WINDOWS_11_VERSION);
    let mut run_full_trust = true;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--name" => name = Some(take_value(args, &mut i, "--name")?),
            "--publisher" => publisher = Some(take_value(args, &mut i, "--publisher")?),
            "--version" => version = Some(take_value(args, &mut i, "--version")?),
            "--executable" => executable = Some(take_value(args, &mut i, "--executable")?),
            "--display-name" => display_name = Some(take_value(args, &mut i, "--display-name")?),
            "--output" => output = Some(PathBuf::from(take_value(args, &mut i, "--output")?)),
            "--min-version" => min_version = take_value(args, &mut i, "--min-version")?,
            "--no-full-trust" => run_full_trust = false,
            "--json" => json = true,
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack manifest`"),
                ));
            }
        }
        i += 1;
    }

    Ok(CliCommand::Manifest(ManifestArgs {
        name: require_flag(name, "--name", "manifest")?,
        publisher: require_flag(publisher, "--publisher", "manifest")?,
        version: require_flag(version, "--version", "manifest")?,
        executable: require_flag(executable, "--executable", "manifest")?,
        display_name: require_flag(display_name, "--display-name", "manifest")?,
        output: require_flag(output, "--output", "manifest")?,
        min_version,
        run_full_trust,
        json,
    }))
}

fn parse_provenance_args(args: &[String]) -> Result<CliCommand> {
    let mut dir: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut commit: Option<String> = None;
    let mut verify: Option<PathBuf> = None;
    let mut repo_uri = String::from(DEFAULT_REPO_URI);
    let mut builder_id = String::from(DEFAULT_BUILDER_ID);
    let mut rustc_version = String::from("1.100.0");
    let mut license_spdx = String::from(POLYFORM_SPDX_ID);
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--dir" => dir = Some(PathBuf::from(take_value(args, &mut i, "--dir")?)),
            "--output" | "--out" => {
                output = Some(PathBuf::from(take_value(args, &mut i, "--output")?));
            }
            "--commit" => commit = Some(take_value(args, &mut i, "--commit")?),
            "--verify" => verify = Some(PathBuf::from(take_value(args, &mut i, "--verify")?)),
            "--repo" | "--repo-uri" => repo_uri = take_value(args, &mut i, "--repo")?,
            "--builder-id" => builder_id = take_value(args, &mut i, "--builder-id")?,
            "--rustc-version" => rustc_version = take_value(args, &mut i, "--rustc-version")?,
            "--license" => license_spdx = take_value(args, &mut i, "--license")?,
            "--json" => json = true,
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack provenance`"),
                ));
            }
        }
        i += 1;
    }

    if verify.is_some() && output.is_some() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "`--verify` cannot be combined with `--output` for `forge-pack provenance`",
        ));
    }

    Ok(CliCommand::Provenance(ProvenanceArgs {
        dir: require_flag(dir, "--dir", "provenance")?,
        output,
        commit,
        verify,
        repo_uri,
        builder_id,
        rustc_version,
        license_spdx,
        json,
    }))
}

fn parse_diff_args(args: &[String]) -> Result<CliCommand> {
    let mut before: Option<PathBuf> = None;
    let mut after: Option<PathBuf> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--before" => before = Some(PathBuf::from(take_value(args, &mut i, "--before")?)),
            "--after" => after = Some(PathBuf::from(take_value(args, &mut i, "--after")?)),
            "--json" => json = true,
            other if !other.starts_with('-') && before.is_none() => {
                before = Some(PathBuf::from(other));
            }
            other if !other.starts_with('-') && after.is_none() => {
                after = Some(PathBuf::from(other));
            }
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack diff`"),
                ));
            }
        }
        i += 1;
    }

    Ok(CliCommand::Diff(DiffArgs {
        before: require_flag(before, "--before", "diff")?,
        after: require_flag(after, "--after", "diff")?,
        json,
    }))
}

fn parse_tar_args(args: &[String]) -> Result<CliCommand> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--input" | "--dir" => {
                input = Some(PathBuf::from(take_value(args, &mut i, "--input")?));
            }
            "--output" | "--out" => {
                output = Some(PathBuf::from(take_value(args, &mut i, "--output")?));
            }
            "--json" => json = true,
            other if !other.starts_with('-') && input.is_none() => {
                input = Some(PathBuf::from(other));
            }
            other if !other.starts_with('-') && output.is_none() => {
                output = Some(PathBuf::from(other));
            }
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack tar`"),
                ));
            }
        }
        i += 1;
    }

    Ok(CliCommand::Tar(TarArgs {
        input: require_flag(input, "--input", "tar")?,
        output: require_flag(output, "--output", "tar")?,
        json,
    }))
}

fn parse_untar_args(args: &[String]) -> Result<CliCommand> {
    let mut archive: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut max_files = DEFAULT_MAX_EXTRACT_FILES;
    let mut max_total_bytes = DEFAULT_MAX_EXTRACT_BYTES;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--archive" | "--input" => {
                archive = Some(PathBuf::from(take_value(args, &mut i, "--archive")?));
            }
            "--output" | "--dest" => {
                output = Some(PathBuf::from(take_value(args, &mut i, "--output")?));
            }
            "--max-files" => {
                let raw = take_value(args, &mut i, "--max-files")?;
                max_files = raw.parse::<usize>().map_err(|_| {
                    ForgeError::new(
                        ERR_PACK_INVALID_ARGUMENT,
                        format!("invalid integer for `--max-files`: `{raw}`"),
                    )
                })?;
            }
            "--max-total-bytes" => {
                let raw = take_value(args, &mut i, "--max-total-bytes")?;
                max_total_bytes = raw.parse::<u64>().map_err(|_| {
                    ForgeError::new(
                        ERR_PACK_INVALID_ARGUMENT,
                        format!("invalid integer for `--max-total-bytes`: `{raw}`"),
                    )
                })?;
            }
            "--json" => json = true,
            other if !other.starts_with('-') && archive.is_none() => {
                archive = Some(PathBuf::from(other));
            }
            other if !other.starts_with('-') && output.is_none() => {
                output = Some(PathBuf::from(other));
            }
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack untar`"),
                ));
            }
        }
        i += 1;
    }

    Ok(CliCommand::Untar(UntarArgs {
        archive: require_flag(archive, "--archive", "untar")?,
        output: require_flag(output, "--output", "untar")?,
        max_files,
        max_total_bytes,
        json,
    }))
}

fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String> {
    *index += 1;
    args.get(*index).cloned().ok_or_else(|| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("missing value for required option `{flag}`"),
        )
    })
}

fn require_flag<T>(val: Option<T>, flag: &str, subcommand: &str) -> Result<T> {
    val.ok_or_else(|| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("missing required flag `{flag}` for `forge-pack {subcommand}`"),
        )
    })
}

fn serialize_json<T: Serialize>(value: &T) -> Result<String> {
    let mut json = serde_json::to_string_pretty(value).map_err(|err| {
        ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "failed to serialize JSON output")
            .with_source(err)
    })?;
    json.push('\n');
    Ok(json)
}

fn help_text() -> String {
    String::from(
        "forge-pack — Deterministic Windows 11 portable & MSIX manifest packaging tool\n\n\
USAGE:\n\
  forge-pack bundle   --input <dir> --output <dir> --name <pkg> --version <semver> \\\n\
                      [--license-file <path>] [--third-party-notices <path>] [--require-license] [--json]\n\
  forge-pack stage    --binary <path> [--binary <path>...] --output-dir <dir> --name <pkg> --version <semver> \\\n\
                      --license-file <path> --third-party-notices <path> \\\n\
                      [--with-sbom [--sbom-workspace <dir>] [--deterministic-timestamp <iso>]] \\\n\
                      [--msix-publisher <CN=...> --msix-name <id> [--msix-display-name <title>]] [--json]\n\
  forge-pack verify   --bundle <zip> --checksums <SHA256SUMS.txt> [--json]\n\
  forge-pack verify   [--dir] <staged_bundle_dir> [--json]\n\
  forge-pack extract  --bundle <zip> --checksums <SHA256SUMS.txt> --output <dir> [--json]\n\
  forge-pack manifest --name <id> --publisher <CN=...> --version <4-part> \\\n\
                      --executable <exe> --display-name <title> --output <AppxManifest.xml> [--json]\n\
  forge-pack sbom     [workspace_root] [--out <path>] [--deterministic-timestamp <iso>] [--json]\n\
  forge-pack provenance --dir <staged_dir> --commit <sha> [--output <path>] [--json]\n\
  forge-pack provenance --dir <staged_dir> --verify <provenance.json> [--json]\n\
  forge-pack diff     --before <dir> --after <dir> [--json]\n\
  forge-pack tar      --input <dir> --output <archive.tar> [--json]\n\
  forge-pack untar    --archive <archive.tar> --output <dir> [--max-files <n>] [--max-total-bytes <n>] [--json]\n",
    )
}
