//! Deterministic portable ZIP bundle creation and cryptographic SHA-256 verification.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use forge_foundation::{ForgeError, Result};
use forge_security::{ct_eq_bytes, sha256_hex};
use serde::{Deserialize, Serialize};

use crate::zip::{ZipEntry, normalize_archive_path, read_zip_archive, write_deterministic_zip};
use crate::{ERR_PACK_INVALID_ARGUMENT, ERR_PACK_IO, ERR_PACK_VERIFICATION_FAILED};

/// Header comment line written at the top of generated `SHA256SUMS.txt` files.
pub const SHA256SUMS_HEADER: &str = "# FORGE-PACK SHA256SUMS v1";

/// Canonical URL for the `PolyForm` Noncommercial License 1.0.0 terms.
pub const POLYFORM_NONCOMMERCIAL_URL: &str =
    "https://polyformproject.org/licenses/noncommercial/1.0.0";

/// Exact `Required Notice:` line mandated by FORGE's root `LICENSE` file under
/// `PolyForm` Noncommercial License 1.0.0.
pub const FORGE_REQUIRED_NOTICE: &str = "Required Notice: Copyright (c) 2026 Enes Hikmet Kayım (https://github.com/eneshikmetkayim/forge)";

const PAYLOAD_PREFIX: &str = "payload/";
const LICENSE_BUNDLE_ENTRY: &str = "LICENSE";
const LICENSE_TXT_BUNDLE_ENTRY: &str = "LICENSE.txt";
const THIRD_PARTY_NOTICES_BUNDLE_ENTRY: &str = "THIRD_PARTY_NOTICES.txt";

/// Validates that `text` contains the complete `PolyForm` Noncommercial License 1.0.0
/// terms/URL ([`POLYFORM_NONCOMMERCIAL_URL`]) and an exact line matching
/// [`FORGE_REQUIRED_NOTICE`].
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] if the text is empty, omits the canonical
/// `PolyForm` Noncommercial 1.0.0 URL or core terms sections, or alters/omits the exact
/// `Required Notice:` line.
pub fn validate_license_notice(text: &str) -> Result<()> {
    if text.trim().is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "license text must not be empty",
        ));
    }

    if !text.contains(POLYFORM_NONCOMMERCIAL_URL) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "license text is missing the canonical PolyForm Noncommercial 1.0.0 URL `{POLYFORM_NONCOMMERCIAL_URL}`"
            ),
        ));
    }

    for required_clause in [
        "PolyForm Noncommercial License 1.0.0",
        "## Acceptance",
        "## Distribution License",
        "## Notices",
        "## Noncommercial Purposes",
        "Any noncommercial purpose is a permitted purpose.",
        "## No Liability",
    ] {
        if !text.contains(required_clause) {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!(
                    "license text appears truncated or incomplete: missing `{required_clause}`"
                ),
            ));
        }
    }

    let has_exact_notice = text
        .lines()
        .any(|line| line.trim_end_matches('\r') == FORGE_REQUIRED_NOTICE);
    if !has_exact_notice {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "license text is missing the exact required notice line `{FORGE_REQUIRED_NOTICE}`"
            ),
        ));
    }

    Ok(())
}

/// Input specification for [`create_portable_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableBundleSpec {
    /// Directory containing payload files to package recursively.
    pub input_dir: PathBuf,
    /// Destination directory where `<name>-<version>.zip` and `SHA256SUMS.txt` are written.
    pub output_dir: PathBuf,
    /// Package identifier (ASCII alphanumeric, `.`, `_`, `-`).
    pub name: String,
    /// Semantic version string (e.g. `0.1.0`).
    pub version: String,
    /// Optional path to an authoritative `LICENSE` file to validate via
    /// [`validate_license_notice`] and stage into the bundle root as `LICENSE`.
    pub license_file: Option<PathBuf>,
    /// Optional path to a `THIRD_PARTY_NOTICES.txt` file to validate as non-empty UTF-8
    /// and stage into the bundle root as `THIRD_PARTY_NOTICES.txt`.
    pub third_party_notices: Option<PathBuf>,
    /// When `true` (or when `license_file` is provided), require a validated `LICENSE` or
    /// `LICENSE.txt` at the bundle root before sealing the archive.
    pub require_license: bool,
}

/// Cryptographic digest record for a single payload entry inside a portable bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleEntryDigest {
    /// Normalized forward-slash relative path inside the ZIP archive.
    pub path: String,
    /// Uncompressed payload byte length.
    pub size_bytes: usize,
    /// Lowercase 64-character SHA-256 digest computed via [`forge_security::sha256_hex`].
    pub sha256: String,
    /// IEEE 802.3 CRC-32 checksum recorded in the ZIP archive.
    pub crc32: u32,
}

/// Structured report returned by [`create_portable_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableBundleReport {
    /// Package name.
    pub name: String,
    /// Package version.
    pub version: String,
    /// Output ZIP archive filename (e.g. `forge-0.1.0.zip`).
    pub bundle_filename: String,
    /// Full path to the generated ZIP archive.
    pub bundle_path: String,
    /// Full path to the generated `SHA256SUMS.txt` manifest.
    pub checksums_path: String,
    /// Lowercase 64-character SHA-256 digest of the ZIP archive bytes.
    pub bundle_sha256: String,
    /// Total byte size of the generated ZIP archive.
    pub bundle_size_bytes: usize,
    /// Sorted list of packaged payload entries and their digests.
    pub entries: Vec<BundleEntryDigest>,
}

/// Structured report returned by [`verify_portable_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyBundleReport {
    /// Verified bundle file path.
    pub bundle_path: String,
    /// Verified `SHA256SUMS.txt` path.
    pub checksums_path: String,
    /// Verified lowercase SHA-256 digest of the ZIP archive.
    pub bundle_sha256: String,
    /// Number of payload entries verified for both CRC-32 and SHA-256 parity.
    pub verified_entry_count: usize,
    /// `true` iff every archive, CRC-32, and SHA-256 invariant passed.
    pub verified: bool,
}

/// Structured report returned by [`extract_portable_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractBundleReport {
    /// Verified bundle file path.
    pub bundle_path: String,
    /// Verified `SHA256SUMS.txt` path.
    pub checksums_path: String,
    /// Destination directory where verified payload files were extracted.
    pub output_dir: String,
    /// Verified lowercase SHA-256 digest of the ZIP archive.
    pub bundle_sha256: String,
    /// Sorted list of normalized relative paths extracted into `output_dir`.
    pub extracted_files: Vec<String>,
    /// `true` iff cryptographic verification and extraction both succeeded.
    pub verified: bool,
}

/// Parsed `SHA256SUMS.txt` manifest containing the archive digest and per-entry digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedChecksums {
    /// Archive filename (e.g. `forge-0.1.0.zip`).
    pub archive_filename: String,
    /// Expected lowercase 64-char SHA-256 hex digest of the archive.
    pub archive_sha256: String,
    /// Map of normalized relative entry path -> expected lowercase 64-char SHA-256 hex digest.
    pub entries: BTreeMap<String, String>,
}

/// Packages all files under `spec.input_dir` into a deterministic Stored ZIP archive
/// (`<output_dir>/<name>-<version>.zip`) and writes a matching deterministic
/// `<output_dir>/SHA256SUMS.txt`.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] if package name/version is invalid or `input_dir`
/// contains no files, or [`ERR_PACK_IO`] on filesystem errors.
pub fn create_portable_bundle(spec: &PortableBundleSpec) -> Result<PortableBundleReport> {
    validate_package_token("package name", &spec.name)?;
    validate_package_token("package version", &spec.version)?;

    if !spec.input_dir.is_dir() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "bundle input directory does not exist or is not a directory: {}",
                spec.input_dir.display()
            ),
        ));
    }

    let mut collected = Vec::new();
    collect_files_recursive(&spec.input_dir, &spec.input_dir, &mut collected)?;
    if collected.is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "bundle input directory contains no files: {}",
                spec.input_dir.display()
            ),
        ));
    }

    collected.sort_by(|a, b| a.0.cmp(&b.0));

    let mut staged_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (rel_path, full_path) in collected {
        let data = fs::read(&full_path).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to read payload file `{}`", full_path.display()),
            )
            .with_source(err)
        })?;
        staged_files.insert(rel_path, data);
    }

    if let Some(license_path) = &spec.license_file {
        stage_validated_license(license_path, &mut staged_files)?;
    }
    if let Some(notices_path) = &spec.third_party_notices {
        stage_third_party_notices(notices_path, &mut staged_files)?;
    }
    if spec.require_license || spec.license_file.is_some() {
        verify_bundle_license_compliance(&staged_files)?;
    }

    let mut zip_entries = Vec::with_capacity(staged_files.len());
    let mut entry_digests = Vec::with_capacity(staged_files.len());

    for (rel_path, data) in staged_files {
        let digest = sha256_hex(&data);
        let entry = ZipEntry::new(&rel_path, data)?;
        entry_digests.push(BundleEntryDigest {
            path: entry.path.clone(),
            size_bytes: entry.data.len(),
            sha256: digest,
            crc32: entry.crc32,
        });
        zip_entries.push(entry);
    }

    let zip_bytes = write_deterministic_zip(&zip_entries)?;
    let bundle_sha256 = sha256_hex(&zip_bytes);

    fs::create_dir_all(&spec.output_dir).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!(
                "failed to create output directory `{}`",
                spec.output_dir.display()
            ),
        )
        .with_source(err)
    })?;

    let bundle_filename = format!("{}-{}.zip", spec.name, spec.version);
    let bundle_path = spec.output_dir.join(&bundle_filename);
    let checksums_path = spec.output_dir.join("SHA256SUMS.txt");

    fs::write(&bundle_path, &zip_bytes).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to write ZIP bundle `{}`", bundle_path.display()),
        )
        .with_source(err)
    })?;

    let checksums_text = format_sha256sums(&bundle_filename, &bundle_sha256, &entry_digests);
    fs::write(&checksums_path, checksums_text.as_bytes()).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!(
                "failed to write checksums manifest `{}`",
                checksums_path.display()
            ),
        )
        .with_source(err)
    })?;

    Ok(PortableBundleReport {
        name: spec.name.clone(),
        version: spec.version.clone(),
        bundle_filename,
        bundle_path: bundle_path.display().to_string(),
        checksums_path: checksums_path.display().to_string(),
        bundle_sha256,
        bundle_size_bytes: zip_bytes.len(),
        entries: entry_digests,
    })
}

/// Formats a deterministic LF-terminated `SHA256SUMS.txt` manifest containing the archive
/// digest and sorted `payload/<path>` entry digests.
pub fn format_sha256sums(
    bundle_filename: &str,
    bundle_sha256: &str,
    entries: &[BundleEntryDigest],
) -> String {
    let mut sorted_entries: Vec<&BundleEntryDigest> = entries.iter().collect();
    sorted_entries.sort_by(|a, b| a.path.cmp(&b.path));

    let mut out = String::new();
    out.push_str(SHA256SUMS_HEADER);
    out.push('\n');
    out.push_str(bundle_sha256);
    out.push_str("  ");
    out.push_str(bundle_filename);
    out.push('\n');
    for entry in sorted_entries {
        out.push_str(&entry.sha256);
        out.push_str("  ");
        out.push_str(PAYLOAD_PREFIX);
        out.push_str(&entry.path);
        out.push('\n');
    }
    out
}

/// Parses and validates a `SHA256SUMS.txt` manifest produced by [`format_sha256sums`].
///
/// # Errors
///
/// Returns [`ERR_PACK_VERIFICATION_FAILED`] if the format, hex digest length/charset, or
/// entry uniqueness is invalid.
pub fn parse_sha256sums(text: &str) -> Result<ParsedChecksums> {
    let mut archive_entry: Option<(String, String)> = None;
    let mut entries = BTreeMap::new();

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((hex_part, label_part)) = line.split_once("  ") else {
            return Err(ForgeError::new(
                ERR_PACK_VERIFICATION_FAILED,
                format!(
                    "malformed SHA256SUMS line {} (expected `<64-hex>  <path>`)",
                    line_idx + 1
                ),
            ));
        };
        if !is_valid_sha256_hex(hex_part) {
            return Err(ForgeError::new(
                ERR_PACK_VERIFICATION_FAILED,
                format!("invalid SHA-256 hex digest on line {}", line_idx + 1),
            ));
        }

        if let Some(rel_raw) = label_part.strip_prefix(PAYLOAD_PREFIX) {
            let norm = normalize_archive_path(rel_raw).map_err(|err| {
                ForgeError::new(
                    ERR_PACK_VERIFICATION_FAILED,
                    format!("unsafe payload path on SHA256SUMS line {}", line_idx + 1),
                )
                .with_source(err)
            })?;
            if entries.insert(norm.clone(), hex_part.to_owned()).is_some() {
                return Err(ForgeError::new(
                    ERR_PACK_VERIFICATION_FAILED,
                    format!("duplicate payload checksum entry `{norm}`"),
                ));
            }
        } else {
            if label_part.is_empty() || label_part.contains('/') || label_part.contains('\\') {
                return Err(ForgeError::new(
                    ERR_PACK_VERIFICATION_FAILED,
                    format!(
                        "invalid archive filename `{label_part}` on line {}",
                        line_idx + 1
                    ),
                ));
            }
            if archive_entry.is_some() {
                return Err(ForgeError::new(
                    ERR_PACK_VERIFICATION_FAILED,
                    "multiple archive digest lines found in SHA256SUMS.txt",
                ));
            }
            archive_entry = Some((label_part.to_owned(), hex_part.to_owned()));
        }
    }

    let Some((archive_filename, archive_sha256)) = archive_entry else {
        return Err(ForgeError::new(
            ERR_PACK_VERIFICATION_FAILED,
            "SHA256SUMS.txt does not contain an archive digest line",
        ));
    };

    Ok(ParsedChecksums {
        archive_filename,
        archive_sha256,
        entries,
    })
}

/// Verifies a portable ZIP bundle against its `SHA256SUMS.txt` manifest:
/// 1. Validates `SHA256SUMS.txt` syntax and verifies the ZIP archive's raw SHA-256 digest
///    using constant-time comparison ([`forge_security::ct_eq_bytes`]).
/// 2. Parses and structurally validates the ZIP archive and every entry's IEEE CRC-32.
/// 3. Confirms exact 1:1 entry-set parity between ZIP contents and `SHA256SUMS.txt` and
///    verifies every entry's SHA-256 digest in constant time.
///
/// # Errors
///
/// Returns [`ERR_PACK_IO`] if files cannot be read, [`crate::ERR_PACK_INVALID_ZIP`] if the
/// ZIP structure or CRC-32 is corrupted, or [`ERR_PACK_VERIFICATION_FAILED`] on any digest
/// or entry mismatch.
pub fn verify_portable_bundle(
    bundle_path: &Path,
    checksums_path: &Path,
) -> Result<VerifyBundleReport> {
    let checksums_text = fs::read_to_string(checksums_path).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!(
                "failed to read checksums file `{}`",
                checksums_path.display()
            ),
        )
        .with_source(err)
    })?;
    let expected = parse_sha256sums(&checksums_text)?;

    let zip_bytes = fs::read(bundle_path).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to read bundle archive `{}`", bundle_path.display()),
        )
        .with_source(err)
    })?;

    let actual_bundle_sha256 = sha256_hex(&zip_bytes);
    if !ct_eq_bytes(
        actual_bundle_sha256.as_bytes(),
        expected.archive_sha256.as_bytes(),
    ) {
        return Err(ForgeError::new(
            ERR_PACK_VERIFICATION_FAILED,
            format!(
                "archive SHA-256 mismatch for `{}`: expected {}, got {actual_bundle_sha256}",
                bundle_path.display(),
                expected.archive_sha256
            ),
        ));
    }

    let entries = read_zip_archive(&zip_bytes)?;
    if entries.len() != expected.entries.len() {
        return Err(ForgeError::new(
            ERR_PACK_VERIFICATION_FAILED,
            format!(
                "bundle entry count mismatch: archive has {}, SHA256SUMS.txt lists {}",
                entries.len(),
                expected.entries.len()
            ),
        ));
    }

    for entry in &entries {
        let Some(expected_entry_hex) = expected.entries.get(&entry.path) else {
            return Err(ForgeError::new(
                ERR_PACK_VERIFICATION_FAILED,
                format!(
                    "unexpected archive entry `{}` absent from SHA256SUMS.txt",
                    entry.path
                ),
            ));
        };
        let actual_entry_hex = sha256_hex(&entry.data);
        if !ct_eq_bytes(actual_entry_hex.as_bytes(), expected_entry_hex.as_bytes()) {
            return Err(ForgeError::new(
                ERR_PACK_VERIFICATION_FAILED,
                format!(
                    "payload SHA-256 mismatch for `{}`: expected {expected_entry_hex}, got {actual_entry_hex}",
                    entry.path
                ),
            ));
        }
    }

    Ok(VerifyBundleReport {
        bundle_path: bundle_path.display().to_string(),
        checksums_path: checksums_path.display().to_string(),
        bundle_sha256: actual_bundle_sha256,
        verified_entry_count: entries.len(),
        verified: true,
    })
}

/// Cryptographically verifies a portable ZIP bundle against `SHA256SUMS.txt` and,
/// strictly after every archive and per-entry digest check passes, extracts its payload
/// files into `output_dir`.
///
/// If verification fails, zero files are created or written under `output_dir`.
///
/// # Errors
///
/// Returns [`ERR_PACK_VERIFICATION_FAILED`] or [`crate::ERR_PACK_INVALID_ZIP`] if
/// integrity verification fails, or [`ERR_PACK_IO`] if filesystem extraction fails.
pub fn extract_portable_bundle(
    bundle_path: &Path,
    checksums_path: &Path,
    output_dir: &Path,
) -> Result<ExtractBundleReport> {
    let verified = verify_portable_bundle(bundle_path, checksums_path)?;
    let zip_bytes = fs::read(bundle_path).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to read verified bundle `{}`", bundle_path.display()),
        )
        .with_source(err)
    })?;
    let entries = read_zip_archive(&zip_bytes)?;

    fs::create_dir_all(output_dir).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!(
                "failed to create extraction directory `{}`",
                output_dir.display()
            ),
        )
        .with_source(err)
    })?;

    let mut extracted_files = Vec::with_capacity(entries.len());
    for entry in entries {
        let normalized = normalize_archive_path(&entry.path)?;
        let mut target_path = output_dir.to_path_buf();
        for segment in normalized.split('/') {
            target_path.push(segment);
        }
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                ForgeError::new(
                    ERR_PACK_IO,
                    format!(
                        "failed to create extracted parent directory `{}`",
                        parent.display()
                    ),
                )
                .with_source(err)
            })?;
        }
        fs::write(&target_path, &entry.data).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to write extracted file `{}`", target_path.display()),
            )
            .with_source(err)
        })?;
        extracted_files.push(normalized);
    }

    Ok(ExtractBundleReport {
        bundle_path: verified.bundle_path,
        checksums_path: verified.checksums_path,
        output_dir: output_dir.display().to_string(),
        bundle_sha256: verified.bundle_sha256,
        extracted_files,
        verified: true,
    })
}

fn stage_validated_license(
    license_path: &Path,
    staged_files: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let license_bytes = fs::read(license_path).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to read license file `{}`", license_path.display()),
        )
        .with_source(err)
    })?;
    let license_text = core::str::from_utf8(&license_bytes).map_err(|err| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "license file `{}` is not valid UTF-8",
                license_path.display()
            ),
        )
        .with_source(err)
    })?;
    validate_license_notice(license_text)?;

    if let Some(existing) = staged_files.get(LICENSE_BUNDLE_ENTRY) {
        if existing.as_slice() != license_bytes.as_slice() {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!(
                    "conflicting `{LICENSE_BUNDLE_ENTRY}` already exists in input directory with different contents than `{}`",
                    license_path.display()
                ),
            ));
        }
    } else {
        staged_files.insert(LICENSE_BUNDLE_ENTRY.to_owned(), license_bytes);
    }
    Ok(())
}

fn stage_third_party_notices(
    notices_path: &Path,
    staged_files: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let notices_bytes = fs::read(notices_path).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!(
                "failed to read third-party notices file `{}`",
                notices_path.display()
            ),
        )
        .with_source(err)
    })?;
    let notices_text = core::str::from_utf8(&notices_bytes).map_err(|err| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "third-party notices file `{}` is not valid UTF-8",
                notices_path.display()
            ),
        )
        .with_source(err)
    })?;
    if notices_text.trim().is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "third-party notices file `{}` must not be empty",
                notices_path.display()
            ),
        ));
    }

    if let Some(existing) = staged_files.get(THIRD_PARTY_NOTICES_BUNDLE_ENTRY) {
        if existing.as_slice() != notices_bytes.as_slice() {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!(
                    "conflicting `{THIRD_PARTY_NOTICES_BUNDLE_ENTRY}` already exists in input directory with different contents than `{}`",
                    notices_path.display()
                ),
            ));
        }
    } else {
        staged_files.insert(THIRD_PARTY_NOTICES_BUNDLE_ENTRY.to_owned(), notices_bytes);
    }
    Ok(())
}

fn verify_bundle_license_compliance(staged_files: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    let mut found_license = false;
    for entry_name in [LICENSE_BUNDLE_ENTRY, LICENSE_TXT_BUNDLE_ENTRY] {
        if let Some(bytes) = staged_files.get(entry_name) {
            found_license = true;
            let text = core::str::from_utf8(bytes).map_err(|err| {
                ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("bundle entry `{entry_name}` is not valid UTF-8"),
                )
                .with_source(err)
            })?;
            validate_license_notice(text).map_err(|err| {
                ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("bundle entry `{entry_name}` failed PolyForm license validation"),
                )
                .with_source(err)
            })?;
        }
    }
    if !found_license {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "bundle requires a validated `{LICENSE_BUNDLE_ENTRY}` or `{LICENSE_TXT_BUNDLE_ENTRY}` at archive root (pass `--license-file <path>` or include a valid `{LICENSE_BUNDLE_ENTRY}` in `--input`)"
            ),
        ));
    }
    Ok(())
}

fn validate_package_token(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 64 {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("{label} must be between 1 and 64 characters"),
        ));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        || value.starts_with('.')
        || value.ends_with('.')
    {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("{label} `{value}` contains disallowed characters"),
        ));
    }
    Ok(())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn collect_files_recursive(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    let read_dir = fs::read_dir(current).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to read directory `{}`", current.display()),
        )
        .with_source(err)
    })?;

    let mut dir_entries = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to read entry in `{}`", current.display()),
            )
            .with_source(err)
        })?;
        dir_entries.push(entry.path());
    }
    dir_entries.sort();

    for path in dir_entries {
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to inspect `{}`", path.display()),
            )
            .with_source(err)
        })?;
        if meta.file_type().is_symlink() {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!(
                    "symlinks are rejected in deterministic portable bundles: `{}`",
                    path.display()
                ),
            ));
        }
        if meta.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).map_err(|err| {
                ForgeError::new(
                    ERR_PACK_IO,
                    format!("failed to relativize `{}`", path.display()),
                )
                .with_source(err)
            })?;
            let rel_str = rel.to_str().ok_or_else(|| {
                ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!(
                        "non-UTF-8 file path cannot be packaged: `{}`",
                        path.display()
                    ),
                )
            })?;
            let normalized = normalize_archive_path(rel_str)?;
            out.push((normalized, path));
        }
    }

    Ok(())
}
