//! Pure-safe deterministic SPDX 2.3 JSON SBOM generator for **FORGE**.
//!
//! Parses Cargo lockfiles (`Cargo.lock` v3/v4), root `Cargo.toml` / `LICENSE` metadata, and
//! `THIRD_PARTY_NOTICES.txt` without external parsers or `unsafe` code, producing
//! byte-for-byte reproducible SPDX 2.3 JSON documents.
//!
//! FORGE workspace packages declare **`PolyForm-Noncommercial-1.0.0`** (source-available,
//! noncommercial license under ADR-007). Third-party crates preserve their upstream license
//! expressions from `THIRD_PARTY_NOTICES.txt` and fall back strictly to `"NOASSERTION"` when
//! not listed—licenses are never fabricated.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use forge_foundation::{ForgeError, Result};
use forge_security::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::bundle::{FORGE_REQUIRED_NOTICE, validate_license_notice};
use crate::{ERR_PACK_INVALID_ARGUMENT, ERR_PACK_IO};

/// Canonical SPDX specification version emitted by `forge-pack sbom`.
pub const SPDX_VERSION: &str = "SPDX-2.3";

/// Canonical SPDX data license for the SBOM document metadata itself.
pub const SPDX_DATA_LICENSE: &str = "CC0-1.0";

/// Canonical SPDX document element identifier.
pub const SPDX_DOCUMENT_ID: &str = "SPDXRef-DOCUMENT";

/// Canonical SPDX sentinel used when a field cannot be asserted without fabrication.
pub const SPDX_NOASSERTION: &str = "NOASSERTION";

/// Canonical SPDX identifier for FORGE's source-available noncommercial license (ADR-007).
pub const POLYFORM_SPDX_ID: &str = "PolyForm-Noncommercial-1.0.0";

/// Default deterministic UTC timestamp used when `--deterministic-timestamp` is omitted so
/// repeated runs on identical inputs yield byte-for-byte identical SPDX JSON.
pub const DEFAULT_DETERMINISTIC_TIMESTAMP: &str = "2026-01-01T00:00:00Z";

/// Default SBOM filename staged inside release bundles when `--with-sbom` is enabled.
pub const DEFAULT_SBOM_FILENAME: &str = "sbom.spdx.json";

const CRATES_IO_REGISTRY_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";
const SPDX_LICENSE_LIST_VERSION: &str = "3.25";

/// Configuration options for deterministic SPDX 2.3 SBOM generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbomOptions {
    /// Deterministic UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) written to
    /// `creationInfo.created`.
    pub deterministic_timestamp: String,
}

impl Default for SbomOptions {
    fn default() -> Self {
        Self {
            deterministic_timestamp: String::from(DEFAULT_DETERMINISTIC_TIMESTAMP),
        }
    }
}

impl SbomOptions {
    /// Creates [`SbomOptions`] with an explicit deterministic UTC timestamp.
    pub fn with_timestamp(timestamp: impl Into<String>) -> Self {
        Self {
            deterministic_timestamp: timestamp.into(),
        }
    }
}

/// Parsed `Cargo.lock` v3/v4 document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoLockDocument {
    /// Lockfile format version (`3` or `4`).
    pub lock_version: u32,
    /// Deterministically sorted `[[package]]` entries.
    pub packages: Vec<CargoLockPackage>,
}

/// Single `[[package]]` entry parsed from `Cargo.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoLockPackage {
    /// Crate package name.
    pub name: String,
    /// Resolved semantic version.
    pub version: String,
    /// Optional upstream registry or VCS source (`None` for local workspace crates).
    pub source: Option<String>,
    /// Optional SHA-256 crate archive checksum recorded by Cargo.
    pub checksum: Option<String>,
    /// Sorted raw dependency specifiers from `dependencies = [...]`.
    pub dependencies: Vec<String>,
}

/// Single crate attribution entry parsed from `THIRD_PARTY_NOTICES.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThirdPartyNoticeEntry {
    /// Crate name.
    pub name: String,
    /// Crate version.
    pub version: String,
    /// Upstream license expression normalized for SPDX, if present.
    pub license: Option<String>,
    /// Upstream repository URL, if present.
    pub repository: Option<String>,
    /// Upstream author attribution, if present and concrete.
    pub authors: Option<String>,
}

/// SPDX 2.3 `creationInfo` metadata block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpdxCreationInfo {
    /// Deterministic ISO-8601 UTC creation timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub created: String,
    /// Tool and organization identifiers that produced the document.
    pub creators: Vec<String>,
    /// SPDX license list version referenced by this document.
    #[serde(rename = "licenseListVersion")]
    pub license_list_version: String,
}

/// SPDX 2.3 cryptographic package checksum entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpdxChecksum {
    /// Hash algorithm identifier (e.g. `"SHA256"`).
    pub algorithm: String,
    /// Lowercase hexadecimal digest string.
    #[serde(rename = "checksumValue")]
    pub checksum_value: String,
}

/// SPDX 2.3 external package manager reference (Package URL / PURL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpdxExternalRef {
    /// Reference category (`"PACKAGE-MANAGER"`).
    #[serde(rename = "referenceCategory")]
    pub reference_category: String,
    /// Reference type (`"purl"`).
    #[serde(rename = "referenceType")]
    pub reference_type: String,
    /// Reference locator (e.g. `"pkg:cargo/serde@1.0.230"`).
    #[serde(rename = "referenceLocator")]
    pub reference_locator: String,
}

/// SPDX 2.3 package record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpdxPackage {
    /// Unique SPDX element identifier within this document.
    #[serde(rename = "SPDXID")]
    pub spdx_id: String,
    /// Package name.
    pub name: String,
    /// Package semantic version.
    #[serde(rename = "versionInfo")]
    pub version_info: String,
    /// Upstream download location or `"NOASSERTION"`.
    #[serde(rename = "downloadLocation")]
    pub download_location: String,
    /// Whether individual package source files were hashed inside this SBOM (`false`).
    #[serde(rename = "filesAnalyzed")]
    pub files_analyzed: bool,
    /// Optional SHA-256 package archive checksums from `Cargo.lock`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checksums: Vec<SpdxChecksum>,
    /// Concluded SPDX license expression or `"NOASSERTION"`.
    #[serde(rename = "licenseConcluded")]
    pub license_concluded: String,
    /// Declared SPDX license expression or `"NOASSERTION"`.
    #[serde(rename = "licenseDeclared")]
    pub license_declared: String,
    /// Copyright notice text or `"NOASSERTION"`.
    #[serde(rename = "copyrightText")]
    pub copyright_text: String,
    /// Optional upstream repository/homepage URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Package manager external references (Cargo PURL).
    #[serde(
        rename = "externalRefs",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub external_refs: Vec<SpdxExternalRef>,
}

/// SPDX 2.3 directed element relationship (`DESCRIBES`, `DEPENDS_ON`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SpdxRelationship {
    /// Source SPDX element identifier.
    #[serde(rename = "spdxElementId")]
    pub spdx_element_id: String,
    /// SPDX relationship type (`"DESCRIBES"` or `"DEPENDS_ON"`).
    #[serde(rename = "relationshipType")]
    pub relationship_type: String,
    /// Target SPDX element identifier.
    #[serde(rename = "relatedSpdxElement")]
    pub related_spdx_element: String,
}

/// Complete deterministic SPDX 2.3 JSON Software Bill of Materials document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpdxDocument {
    /// SPDX format version (`"SPDX-2.3"`).
    #[serde(rename = "spdxVersion")]
    pub spdx_version: String,
    /// Data license for the SBOM document itself (`"CC0-1.0"`).
    #[serde(rename = "dataLicense")]
    pub data_license: String,
    /// Root document identifier (`"SPDXRef-DOCUMENT"`).
    #[serde(rename = "SPDXID")]
    pub spdx_id: String,
    /// Human-readable document name.
    pub name: String,
    /// Globally unique, deterministically derived document namespace URI.
    #[serde(rename = "documentNamespace")]
    pub document_namespace: String,
    /// Creation metadata including deterministic UTC timestamp.
    #[serde(rename = "creationInfo")]
    pub creation_info: SpdxCreationInfo,
    /// Explanatory document comment accurately describing licensing boundaries.
    pub comment: String,
    /// Sorted list of primary workspace package `SPDXID`s described by this document.
    #[serde(rename = "documentDescribes")]
    pub document_describes: Vec<String>,
    /// Sorted list of all workspace and third-party packages.
    pub packages: Vec<SpdxPackage>,
    /// Sorted, deduplicated list of `DESCRIBES` and `DEPENDS_ON` relationships.
    pub relationships: Vec<SpdxRelationship>,
}

#[derive(Debug, Clone)]
struct WorkspaceMetadata {
    name: String,
    version: String,
    license: String,
    repository: Option<String>,
    copyright_notice: String,
}

type PackageVersionIndex = BTreeMap<(String, String), Vec<(Option<String>, String)>>;

/// Validates that `timestamp` strictly matches ISO-8601 UTC `YYYY-MM-DDTHH:MM:SSZ`.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] if `timestamp` is not a valid UTC timestamp string.
pub fn validate_iso_utc_timestamp(timestamp: &str) -> Result<()> {
    let bytes = timestamp.as_bytes();
    let valid_shape = bytes.len() == 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'Z'
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && bytes[11..13].iter().all(u8::is_ascii_digit)
        && bytes[14..16].iter().all(u8::is_ascii_digit)
        && bytes[17..19].iter().all(u8::is_ascii_digit);

    if !valid_shape {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "invalid deterministic timestamp `{timestamp}` (expected UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`)"
            ),
        ));
    }
    let month: u8 = timestamp[5..7].parse().unwrap_or(0);
    let day: u8 = timestamp[8..10].parse().unwrap_or(0);
    let hour: u8 = timestamp[11..13].parse().unwrap_or(99);
    let minute: u8 = timestamp[14..16].parse().unwrap_or(99);
    let second: u8 = timestamp[17..19].parse().unwrap_or(99);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "deterministic timestamp `{timestamp}` has out-of-range calendar or clock components"
            ),
        ));
    }
    Ok(())
}

/// Pure-safe parser for Cargo lockfiles (`Cargo.lock` format v3 and v4).
///
/// Extracts all `[[package]]` entries (`name`, `version`, `source`, `checksum`,
/// `dependencies`) in deterministic sorted order.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] if the lockfile format version is unsupported,
/// contains syntax errors, or defines zero packages.
pub fn parse_cargo_lock(text: &str) -> Result<CargoLockDocument> {
    let mut lock_version: Option<u32> = None;
    let mut packages: Vec<CargoLockPackage> = Vec::new();
    let mut current: Option<CargoLockPackage> = None;
    let mut in_dependencies = false;

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if in_dependencies {
            if let Some(pkg) = current.as_mut() {
                let ended = parse_dependency_array_fragment(line, &mut pkg.dependencies, line_idx)?;
                if ended {
                    in_dependencies = false;
                }
                continue;
            }
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!(
                    "unexpected dependencies array outside [[package]] on line {}",
                    line_idx + 1
                ),
            ));
        }

        if line == "[[package]]" {
            if let Some(pkg) = current.take() {
                finalize_lock_package(pkg, &mut packages, line_idx)?;
            }
            current = Some(CargoLockPackage {
                name: String::new(),
                version: String::new(),
                source: None,
                checksum: None,
                dependencies: Vec::new(),
            });
            continue;
        }

        if line.starts_with('[') {
            if let Some(pkg) = current.take() {
                finalize_lock_package(pkg, &mut packages, line_idx)?;
            }
            continue;
        }

        let Some((key_raw, val_raw)) = line.split_once('=') else {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!("malformed Cargo.lock assignment on line {}", line_idx + 1),
            ));
        };
        let key = key_raw.trim();
        let val = val_raw.trim();

        if let Some(pkg) = current.as_mut() {
            in_dependencies = apply_lock_package_field(pkg, key, val, line_idx)?;
        } else if key == "version" {
            let parsed = val.parse::<u32>().map_err(|_| {
                ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!(
                        "invalid Cargo.lock version `{val}` on line {}",
                        line_idx + 1
                    ),
                )
            })?;
            lock_version = Some(parsed);
        }
    }

    if in_dependencies {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "unterminated `dependencies = [` array in Cargo.lock",
        ));
    }
    if let Some(pkg) = current.take() {
        finalize_lock_package(pkg, &mut packages, text.lines().count())?;
    }
    finalize_cargo_lock_document(lock_version, packages)
}

fn finalize_cargo_lock_document(
    lock_version: Option<u32>,
    mut packages: Vec<CargoLockPackage>,
) -> Result<CargoLockDocument> {
    let resolved_version = lock_version.unwrap_or(3);
    if !(3..=4).contains(&resolved_version) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("unsupported Cargo.lock version `{resolved_version}` (expected v3 or v4)"),
        ));
    }
    if packages.is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "Cargo.lock does not contain any [[package]] entries",
        ));
    }
    for pkg in &mut packages {
        pkg.dependencies.sort();
        pkg.dependencies.dedup();
    }
    packages.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.source.cmp(&b.source))
    });
    Ok(CargoLockDocument {
        lock_version: resolved_version,
        packages,
    })
}

fn apply_lock_package_field(
    pkg: &mut CargoLockPackage,
    key: &str,
    val: &str,
    line_idx: usize,
) -> Result<bool> {
    match key {
        "name" => pkg.name = parse_toml_string(val, line_idx)?,
        "version" => pkg.version = parse_toml_string(val, line_idx)?,
        "source" => pkg.source = Some(parse_toml_string(val, line_idx)?),
        "checksum" => pkg.checksum = Some(parse_toml_string(val, line_idx)?),
        "dependencies" => {
            let Some(after_bracket) = val.strip_prefix('[') else {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("expected `[` for dependencies on line {}", line_idx + 1),
                ));
            };
            let ended =
                parse_dependency_array_fragment(after_bracket, &mut pkg.dependencies, line_idx)?;
            return Ok(!ended);
        }
        _ => {}
    }
    Ok(false)
}

/// Parses `THIRD_PARTY_NOTICES.txt` crate inventory entries keyed by `(name, version)`.
///
/// Missing entries are never guessed or fabricated; callers fall back to `"NOASSERTION"`.
pub fn parse_third_party_notices(text: &str) -> BTreeMap<(String, String), ThirdPartyNoticeEntry> {
    let mut map: BTreeMap<(String, String), ThirdPartyNoticeEntry> = BTreeMap::new();
    let mut active_key: Option<(String, String)> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            active_key = None;
            continue;
        }

        if let Some(trimmed) = line.strip_prefix("  ") {
            if let Some(key) = &active_key
                && let Some(entry) = map.get_mut(key)
            {
                let trimmed = trimmed.trim();
                if let Some(val) = trimmed.strip_prefix("License:") {
                    let normalized = normalize_spdx_license(val.trim());
                    if !normalized.is_empty() {
                        entry.license = Some(normalized);
                    }
                } else if let Some(val) = trimmed.strip_prefix("Repository:") {
                    let repo = val.trim();
                    if !repo.is_empty() {
                        entry.repository = Some(repo.to_owned());
                    }
                } else if let Some(val) = trimmed.strip_prefix("Authors:") {
                    let authors = val.trim();
                    if !authors.is_empty() && !authors.starts_with("(see upstream") {
                        entry.authors = Some(authors.to_owned());
                    }
                }
            }
            continue;
        }

        if let Some((name, version)) = parse_notice_header_line(line) {
            let key = (name.to_owned(), version.to_owned());
            map.entry(key.clone())
                .or_insert_with(|| ThirdPartyNoticeEntry {
                    name: name.to_owned(),
                    version: version.to_owned(),
                    license: None,
                    repository: None,
                    authors: None,
                });
            active_key = Some(key);
        } else {
            active_key = None;
        }
    }

    map
}

/// Generates a deterministic SPDX 2.3 SBOM document from a Cargo workspace root containing
/// `Cargo.lock` (and optional root `Cargo.toml`, `LICENSE`, and `THIRD_PARTY_NOTICES.txt`).
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] on invalid options or malformed `Cargo.lock`, or
/// [`ERR_PACK_IO`] if `Cargo.lock` cannot be read.
pub fn generate_spdx_sbom(workspace_root: &Path, options: &SbomOptions) -> Result<SpdxDocument> {
    validate_iso_utc_timestamp(&options.deterministic_timestamp)?;

    let lock_path = workspace_root.join("Cargo.lock");
    let lock_text = fs::read_to_string(&lock_path).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to read Cargo.lock at `{}`", lock_path.display()),
        )
        .with_source(err)
    })?;
    let lock_doc = parse_cargo_lock(&lock_text)?;

    let metadata = read_workspace_metadata(workspace_root)?;
    let notices_path = workspace_root.join("THIRD_PARTY_NOTICES.txt");
    let third_party_notices = if notices_path.is_file() {
        let notices_text = fs::read_to_string(&notices_path).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!(
                    "failed to read THIRD_PARTY_NOTICES.txt at `{}`",
                    notices_path.display()
                ),
            )
            .with_source(err)
        })?;
        parse_third_party_notices(&notices_text)
    } else {
        BTreeMap::new()
    };

    Ok(build_spdx_document(
        &lock_doc,
        &lock_text,
        &metadata,
        &third_party_notices,
        options,
    ))
}

/// Serializes an [`SpdxDocument`] into canonical pretty-printed, LF-terminated SPDX 2.3 JSON.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] if JSON serialization fails.
pub fn render_spdx_sbom_json(document: &SpdxDocument) -> Result<String> {
    let mut json = serde_json::to_string_pretty(document).map_err(|err| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "failed to serialize SPDX 2.3 SBOM document to JSON",
        )
        .with_source(err)
    })?;
    json.push('\n');
    Ok(json)
}

/// Generates a deterministic SPDX 2.3 SBOM document and returns both the structured
/// [`SpdxDocument`] and its canonical byte-for-byte reproducible JSON string.
///
/// # Errors
///
/// Propagates errors from [`generate_spdx_sbom`] and [`render_spdx_sbom_json`].
pub fn generate_spdx_sbom_json(
    workspace_root: &Path,
    options: &SbomOptions,
) -> Result<(SpdxDocument, String)> {
    let document = generate_spdx_sbom(workspace_root, options)?;
    let json = render_spdx_sbom_json(&document)?;
    Ok((document, json))
}

fn build_spdx_document(
    lock_doc: &CargoLockDocument,
    lock_text: &str,
    metadata: &WorkspaceMetadata,
    notices: &BTreeMap<(String, String), ThirdPartyNoticeEntry>,
    options: &SbomOptions,
) -> SpdxDocument {
    let mut used_ids: BTreeSet<String> = BTreeSet::new();
    let mut pkg_ids: Vec<String> = Vec::with_capacity(lock_doc.packages.len());
    let mut by_name_version: PackageVersionIndex = BTreeMap::new();
    let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for pkg in &lock_doc.packages {
        let base_id = make_spdx_package_id(&pkg.name, &pkg.version);
        let spdx_id = disambiguate_spdx_id(base_id, &mut used_ids);
        by_name_version
            .entry((pkg.name.clone(), pkg.version.clone()))
            .or_default()
            .push((pkg.source.clone(), spdx_id.clone()));
        by_name
            .entry(pkg.name.clone())
            .or_default()
            .push(spdx_id.clone());
        pkg_ids.push(spdx_id);
    }

    let mut spdx_packages = Vec::with_capacity(lock_doc.packages.len());
    let mut workspace_ids: Vec<String> = Vec::new();
    let mut rel_set: BTreeSet<(String, String, String)> = BTreeSet::new();

    for (pkg, spdx_id) in lock_doc.packages.iter().zip(pkg_ids.iter()) {
        if pkg.source.is_none() {
            workspace_ids.push(spdx_id.clone());
        }
        spdx_packages.push(build_spdx_package(pkg, spdx_id, metadata, notices));
        for raw_dep in &pkg.dependencies {
            if let Some(target_id) = resolve_dependency_spdx_id(raw_dep, &by_name_version, &by_name)
            {
                rel_set.insert((spdx_id.clone(), String::from("DEPENDS_ON"), target_id));
            }
        }
    }

    spdx_packages.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version_info.cmp(&b.version_info))
            .then_with(|| a.spdx_id.cmp(&b.spdx_id))
    });

    let mut document_describes = if workspace_ids.is_empty() {
        spdx_packages.iter().map(|p| p.spdx_id.clone()).collect()
    } else {
        workspace_ids
    };
    document_describes.sort();
    document_describes.dedup();

    for described_id in &document_describes {
        rel_set.insert((
            String::from(SPDX_DOCUMENT_ID),
            String::from("DESCRIBES"),
            described_id.clone(),
        ));
    }

    let relationships = rel_set
        .into_iter()
        .map(
            |(spdx_element_id, relationship_type, related_spdx_element)| SpdxRelationship {
                spdx_element_id,
                relationship_type,
                related_spdx_element,
            },
        )
        .collect();

    let lock_digest = sha256_hex(lock_text.as_bytes());
    let short_digest = &lock_digest[..16];
    let doc_name = format!("{}-{}", metadata.name, metadata.version);
    let namespace_base = metadata
        .repository
        .as_deref()
        .unwrap_or("https://github.com/eneshikmetkayim/forge")
        .trim_end_matches('/');
    let document_namespace = format!("{namespace_base}/spdx/{doc_name}-{short_digest}");

    let comment = if metadata.license == POLYFORM_SPDX_ID {
        String::from(
            "Generated deterministically by forge-pack. FORGE is source-available under PolyForm-Noncommercial-1.0.0; third-party crates retain their respective upstream licenses.",
        )
    } else {
        String::from(
            "Generated deterministically by forge-pack from Cargo.lock and workspace license metadata.",
        )
    };

    SpdxDocument {
        spdx_version: String::from(SPDX_VERSION),
        data_license: String::from(SPDX_DATA_LICENSE),
        spdx_id: String::from(SPDX_DOCUMENT_ID),
        name: doc_name,
        document_namespace,
        creation_info: SpdxCreationInfo {
            created: options.deterministic_timestamp.clone(),
            creators: vec![
                format!("Tool: forge-pack-{}", env!("CARGO_PKG_VERSION")),
                String::from("Organization: FORGE Project"),
            ],
            license_list_version: String::from(SPDX_LICENSE_LIST_VERSION),
        },
        comment,
        document_describes,
        packages: spdx_packages,
        relationships,
    }
}

fn build_spdx_package(
    pkg: &CargoLockPackage,
    spdx_id: &str,
    metadata: &WorkspaceMetadata,
    notices: &BTreeMap<(String, String), ThirdPartyNoticeEntry>,
) -> SpdxPackage {
    let (download_location, license_expr, copyright_text, homepage) = if pkg.source.is_none() {
        let dl = metadata
            .repository
            .clone()
            .unwrap_or_else(|| String::from(SPDX_NOASSERTION));
        (
            dl,
            metadata.license.clone(),
            metadata.copyright_notice.clone(),
            metadata.repository.clone(),
        )
    } else {
        let notice = notices.get(&(pkg.name.clone(), pkg.version.clone()));
        let dl = download_location_for_external(pkg);
        let license = notice
            .and_then(|n| n.license.clone())
            .unwrap_or_else(|| String::from(SPDX_NOASSERTION));
        let copyright = notice
            .and_then(|n| n.authors.clone())
            .unwrap_or_else(|| String::from(SPDX_NOASSERTION));
        let repo = notice.and_then(|n| n.repository.clone());
        (dl, license, copyright, repo)
    };

    let mut checksums = Vec::new();
    if let Some(hex) = &pkg.checksum {
        checksums.push(SpdxChecksum {
            algorithm: String::from("SHA256"),
            checksum_value: hex.to_ascii_lowercase(),
        });
    }

    SpdxPackage {
        spdx_id: spdx_id.to_owned(),
        name: pkg.name.clone(),
        version_info: pkg.version.clone(),
        download_location,
        files_analyzed: false,
        checksums,
        license_concluded: license_expr.clone(),
        license_declared: license_expr,
        copyright_text,
        homepage,
        external_refs: vec![SpdxExternalRef {
            reference_category: String::from("PACKAGE-MANAGER"),
            reference_type: String::from("purl"),
            reference_locator: format!("pkg:cargo/{}@{}", pkg.name, pkg.version),
        }],
    }
}

fn read_workspace_metadata(workspace_root: &Path) -> Result<WorkspaceMetadata> {
    let mut name = String::from("forge-workspace");
    let mut version = String::from("0.1.0");
    let mut license: Option<String> = None;
    let mut repository: Option<String> = None;

    let cargo_toml_path = workspace_root.join("Cargo.toml");
    if cargo_toml_path.is_file() {
        let toml_text = fs::read_to_string(&cargo_toml_path).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!(
                    "failed to read Cargo.toml at `{}`",
                    cargo_toml_path.display()
                ),
            )
            .with_source(err)
        })?;
        let mut active_section = String::new();
        for (idx, raw_line) in toml_text.lines().enumerate() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                line[1..line.len() - 1]
                    .trim()
                    .clone_into(&mut active_section);
                continue;
            }
            if active_section != "workspace.package" && active_section != "package" {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if !val.starts_with('"') {
                continue;
            }
            let Ok(parsed) = parse_toml_string(val, idx) else {
                continue;
            };
            match key {
                "name" if active_section == "package" => name = parsed,
                "version" => version = parsed,
                "license" => license = Some(normalize_spdx_license(&parsed)),
                "repository" => repository = Some(parsed),
                _ => {}
            }
        }
    }

    let license_path = workspace_root.join("LICENSE");
    let mut copyright_notice = String::from(SPDX_NOASSERTION);
    if license_path.is_file() {
        let license_text = fs::read_to_string(&license_path).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to read LICENSE at `{}`", license_path.display()),
            )
            .with_source(err)
        })?;
        if validate_license_notice(&license_text).is_ok() {
            license = Some(String::from(POLYFORM_SPDX_ID));
            copyright_notice = String::from(FORGE_REQUIRED_NOTICE);
        }
    }

    let resolved_license = license.unwrap_or_else(|| String::from(SPDX_NOASSERTION));
    Ok(WorkspaceMetadata {
        name,
        version,
        license: resolved_license,
        repository,
        copyright_notice,
    })
}

fn download_location_for_external(pkg: &CargoLockPackage) -> String {
    match pkg.source.as_deref() {
        Some(CRATES_IO_REGISTRY_SOURCE) => format!(
            "https://crates.io/api/v1/crates/{}/{}/download",
            pkg.name, pkg.version
        ),
        Some(other) => other.to_owned(),
        None => String::from(SPDX_NOASSERTION),
    }
}

fn resolve_dependency_spdx_id(
    raw_dep: &str,
    by_name_version: &PackageVersionIndex,
    by_name: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    let mut parts = raw_dep.split_whitespace();
    let dep_name = parts.next()?;
    let dep_version = parts.next();
    let dep_source = parts.next().map(|s| s.trim_matches(['(', ')']));

    if let Some(version) = dep_version {
        let candidates = by_name_version.get(&(dep_name.to_owned(), version.to_owned()))?;
        if let Some(src) = dep_source
            && let Some((_, id)) = candidates
                .iter()
                .find(|(cand_src, _)| cand_src.as_deref() == Some(src))
        {
            return Some(id.clone());
        }
        return candidates.first().map(|(_, id)| id.clone());
    }

    by_name.get(dep_name).and_then(|ids| ids.first().cloned())
}

fn make_spdx_package_id(name: &str, version: &str) -> String {
    let mut out = String::from("SPDXRef-Package-");
    push_spdx_sanitized(&mut out, name);
    out.push('-');
    push_spdx_sanitized(&mut out, version);
    out
}

fn push_spdx_sanitized(out: &mut String, text: &str) {
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
}

fn disambiguate_spdx_id(base: String, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.clone()) {
        return base;
    }
    let mut suffix: usize = 2;
    loop {
        let candidate = format!("{base}-{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn normalize_spdx_license(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed.replace(" / ", " OR ")
}

fn parse_notice_header_line(line: &str) -> Option<(&str, &str)> {
    let mut parts = line.split_whitespace();
    let name = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let valid_name = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    let valid_version =
        version.as_bytes().first().is_some_and(u8::is_ascii_digit) && version.contains('.');
    if valid_name && valid_version {
        Some((name, version))
    } else {
        None
    }
}

fn finalize_lock_package(
    pkg: CargoLockPackage,
    out: &mut Vec<CargoLockPackage>,
    line_idx: usize,
) -> Result<()> {
    if pkg.name.is_empty() || pkg.version.is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "Cargo.lock [[package]] ending near line {} is missing required `name` or `version`",
                line_idx + 1
            ),
        ));
    }
    out.push(pkg);
    Ok(())
}

fn parse_dependency_array_fragment(
    fragment: &str,
    out: &mut Vec<String>,
    line_idx: usize,
) -> Result<bool> {
    let mut rest = fragment.trim();
    loop {
        if rest.is_empty() {
            return Ok(false);
        }
        if let Some(after_close) = rest.strip_prefix(']') {
            if !after_close.trim().is_empty() {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!(
                        "unexpected trailing tokens after `]` on Cargo.lock line {}",
                        line_idx + 1
                    ),
                ));
            }
            return Ok(true);
        }
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim();
            continue;
        }
        if !rest.starts_with('"') {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!(
                    "expected quoted dependency string in Cargo.lock line {}",
                    line_idx + 1
                ),
            ));
        }
        let (parsed, remaining) = parse_toml_string_prefix(rest, line_idx)?;
        out.push(parsed);
        rest = remaining.trim();
    }
}

fn parse_toml_string(val: &str, line_idx: usize) -> Result<String> {
    let (parsed, remaining) = parse_toml_string_prefix(val, line_idx)?;
    if !remaining.trim().is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "unexpected trailing characters after string literal on line {}",
                line_idx + 1
            ),
        ));
    }
    Ok(parsed)
}

fn parse_toml_string_prefix(input: &str, line_idx: usize) -> Result<(String, &str)> {
    let Some(after_open) = input.strip_prefix('"') else {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("expected opening quote on line {}", line_idx + 1),
        ));
    };
    let mut out = String::new();
    let mut chars = after_open.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, &after_open[idx + 1..])),
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    return Err(ForgeError::new(
                        ERR_PACK_INVALID_ARGUMENT,
                        format!("unterminated escape sequence on line {}", line_idx + 1),
                    ));
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    Err(ForgeError::new(
        ERR_PACK_INVALID_ARGUMENT,
        format!("unterminated string literal on line {}", line_idx + 1),
    ))
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}
