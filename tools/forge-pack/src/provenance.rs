//! Pure-safe deterministic **SLSA Provenance v1.0** attestation generator and verifier
//! (`https://in-toto.io/Statement/v1`, `https://slsa.dev/provenance/v1`) for **FORGE**.
//!
//! Enumerates every regular file in a staged bundle directory in deterministic
//! lexicographical relative-path order (forward slashes), hashes each file with SHA-256,
//! links any staged SPDX SBOM (`SBOM.spdx.json` / `sbom.spdx.json`) in
//! `resolvedDependencies`, and emits canonical byte-for-byte reproducible JSON.
//!
//! Verification ([`verify_slsa_provenance`]) strictly validates the in-toto/SLSA envelope
//! and rejects unsafe subject paths (`../`, absolute drive paths, UNC paths, Windows
//! Alternate Data Streams, control characters) before touching the filesystem, then
//! checks every on-disk file using constant-time digest comparison and flags missing,
//! extra, or tampered files.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use forge_foundation::ForgeError;
use forge_security::{ct_eq_bytes, sha256_hex};
use serde::{Deserialize, Serialize};

use crate::bundle::collect_files_recursive;
use crate::sbom::POLYFORM_SPDX_ID;
use crate::zip::normalize_archive_path;
use crate::{ERR_PACK_INVALID_ARGUMENT, ERR_PACK_IO, ERR_PACK_VERIFICATION_FAILED, PackError};

/// Canonical in-toto v1 Statement `_type` URI.
pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

/// Canonical SLSA Provenance v1.0 `predicateType` URI.
pub const SLSA_PROVENANCE_PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";

/// Canonical FORGE SLSA `buildType` URI for staged release bundles.
pub const SLSA_BUILD_TYPE: &str = "https://github.com/eneshikmetkayim/forge/slsa/staged-bundle/v1";

/// Default FORGE repository URI embedded in provenance attestations.
pub const DEFAULT_REPO_URI: &str = "https://github.com/eneshikmetkayim/forge";

/// Default SLSA `builder.id` URI identifying `forge-pack`.
pub const DEFAULT_BUILDER_ID: &str = "https://github.com/eneshikmetkayim/forge/tools/forge-pack";

/// Input request for deterministic SLSA Provenance v1.0 generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceRequest {
    /// Directory containing staged bundle files to attest.
    pub staged_dir: PathBuf,
    /// Canonical source repository URI (e.g. `https://github.com/eneshikmetkayim/forge`).
    pub repo_uri: String,
    /// Git commit SHA (7..=64 hex characters) built to produce the staged bundle.
    pub commit_sha: String,
    /// SLSA `runDetails.builder.id` URI.
    pub builder_id: String,
    /// Rust toolchain version string recorded in build parameters (e.g. `1.100.0`).
    pub rustc_version: String,
    /// SPDX license identifier for the produced bundle (defaults to `PolyForm-Noncommercial-1.0.0`).
    pub license_spdx: String,
}

impl ProvenanceRequest {
    /// Constructs a [`ProvenanceRequest`] with canonical FORGE defaults for `repo_uri`,
    /// `builder_id`, `rustc_version`, and `license_spdx` (`PolyForm-Noncommercial-1.0.0`).
    pub fn new(staged_dir: impl Into<PathBuf>, commit_sha: impl Into<String>) -> Self {
        Self {
            staged_dir: staged_dir.into(),
            repo_uri: String::from(DEFAULT_REPO_URI),
            commit_sha: commit_sha.into(),
            builder_id: String::from(DEFAULT_BUILDER_ID),
            rustc_version: String::from("1.100.0"),
            license_spdx: String::from(POLYFORM_SPDX_ID),
        }
    }
}

/// Single attested artifact entry in an in-toto v1 `subject` array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaSubject {
    /// Normalized forward-slash relative path inside the staged bundle directory.
    pub name: String,
    /// Cryptographic digest map (always contains `"sha256"` lowercase 64-char hex).
    pub digest: BTreeMap<String, String>,
}

/// SLSA v1.0 `ResourceDescriptor` entry in `buildDefinition.resolvedDependencies`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaResourceDescriptor {
    /// Resource URI (e.g. `git+https://...` or `file://SBOM.spdx.json`).
    pub uri: String,
    /// Optional local artifact name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Cryptographic or VCS digests identifying the resolved dependency.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub digest: BTreeMap<String, String>,
    /// Optional IANA media type (e.g. `application/spdx+json`).
    #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
}

/// External build parameters recorded in `predicate.buildDefinition.externalParameters`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaExternalParameters {
    /// Source repository URI.
    pub repository: String,
    /// Source Git commit SHA.
    #[serde(rename = "commitSha")]
    pub commit_sha: String,
    /// Declared SPDX license identifier (`PolyForm-Noncommercial-1.0.0`).
    #[serde(rename = "licenseSpdx")]
    pub license_spdx: String,
}

/// Internal builder parameters recorded in `predicate.buildDefinition.internalParameters`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaInternalParameters {
    /// Rust compiler version string.
    #[serde(rename = "rustcVersion")]
    pub rustc_version: String,
    /// Version of `forge-pack` that produced the attestation.
    #[serde(rename = "packVersion")]
    pub pack_version: String,
}

/// SLSA Provenance v1.0 `buildDefinition` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaBuildDefinition {
    /// URI defining the build parameter schema.
    #[serde(rename = "buildType")]
    pub build_type: String,
    /// User/trigger-supplied build parameters.
    #[serde(rename = "externalParameters")]
    pub external_parameters: SlsaExternalParameters,
    /// Builder-controlled internal parameters.
    #[serde(rename = "internalParameters")]
    pub internal_parameters: SlsaInternalParameters,
    /// Deterministically sorted resolved dependencies (source repository + optional linked SBOM).
    #[serde(rename = "resolvedDependencies")]
    pub resolved_dependencies: Vec<SlsaResourceDescriptor>,
}

/// SLSA Provenance v1.0 `runDetails.builder` descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaBuilder {
    /// Unique URI identifying the builder platform/tool.
    pub id: String,
    /// Deterministic sorted map of builder component versions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub version: BTreeMap<String, String>,
}

/// SLSA Provenance v1.0 `runDetails.metadata` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaBuildMetadata {
    /// Deterministic content-derived invocation identifier.
    #[serde(rename = "invocationId")]
    pub invocation_id: String,
}

/// SLSA Provenance v1.0 `runDetails` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaRunDetails {
    /// Builder identity and component versions.
    pub builder: SlsaBuilder,
    /// Deterministic invocation metadata.
    pub metadata: SlsaBuildMetadata,
}

/// SLSA Provenance v1.0 `predicate` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaProvenancePredicate {
    /// Inputs and resolved dependencies of the build.
    #[serde(rename = "buildDefinition")]
    pub build_definition: SlsaBuildDefinition,
    /// Builder details and deterministic invocation metadata.
    #[serde(rename = "runDetails")]
    pub run_details: SlsaRunDetails,
}

/// Complete in-toto v1 Statement wrapping a SLSA Provenance v1.0 predicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaProvenanceStatement {
    /// Always [`IN_TOTO_STATEMENT_TYPE`] (`https://in-toto.io/Statement/v1`).
    #[serde(rename = "_type")]
    pub statement_type: String,
    /// Lexicographically sorted list of attested bundle files and their SHA-256 digests.
    pub subject: Vec<SlsaSubject>,
    /// Always [`SLSA_PROVENANCE_PREDICATE_TYPE`] (`https://slsa.dev/provenance/v1`).
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// SLSA Provenance v1.0 predicate payload.
    pub predicate: SlsaProvenancePredicate,
}

/// Detail record for a single attested subject whose on-disk SHA-256 digest diverged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperedSubject {
    /// Normalized forward-slash relative path of the tampered file.
    pub path: String,
    /// Expected lowercase 64-character SHA-256 digest from the provenance statement.
    pub expected_sha256: String,
    /// Actual lowercase 64-character SHA-256 digest computed from on-disk bytes.
    pub actual_sha256: String,
}

/// Structured verification report returned by [`verify_slsa_provenance`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceVerifyReport {
    /// Path to the staged directory verified.
    pub staged_dir: String,
    /// Total number of attested subjects declared in the provenance statement.
    pub subject_count: usize,
    /// Number of subjects whose on-disk SHA-256 matched the provenance digest.
    pub verified_count: usize,
    /// Sorted relative paths declared in provenance subjects but absent on disk.
    pub missing_files: Vec<String>,
    /// Sorted relative paths present on disk but absent from provenance subjects.
    pub extra_files: Vec<String>,
    /// Sorted details for files whose on-disk SHA-256 differed from provenance.
    pub tampered_files: Vec<TamperedSubject>,
    /// `true` iff `missing_files`, `extra_files`, and `tampered_files` are all empty.
    pub verified: bool,
}

impl ProvenanceVerifyReport {
    /// Returns `Ok(())` if every attested subject verified cleanly with no missing, extra,
    /// or tampered files; otherwise returns [`ERR_PACK_VERIFICATION_FAILED`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_PACK_VERIFICATION_FAILED`] summarizing any missing, extra, or
    /// tampered files.
    pub fn assert_verified(&self) -> Result<(), PackError> {
        if self.verified {
            return Ok(());
        }
        Err(ForgeError::new(
            ERR_PACK_VERIFICATION_FAILED,
            format!(
                "SLSA provenance verification failed for `{}`: {} missing, {} extra, {} tampered",
                self.staged_dir,
                self.missing_files.len(),
                self.extra_files.len(),
                self.tampered_files.len(),
            ),
        ))
    }
}

/// Generates a deterministic SLSA Provenance v1.0 [`SlsaProvenanceStatement`] for all
/// files inside `request.staged_dir`.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] if any request field is invalid, `staged_dir` is
/// not a directory or contains no files, or any path violates archive path hardening.
/// Returns [`ERR_PACK_IO`] on filesystem read failures.
pub fn generate_slsa_provenance(
    request: &ProvenanceRequest,
) -> Result<SlsaProvenanceStatement, PackError> {
    validate_provenance_request(request)?;

    let mut collected = Vec::new();
    collect_files_recursive(&request.staged_dir, &request.staged_dir, &mut collected)?;
    if collected.is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "staged directory contains no files for provenance attestation: {}",
                request.staged_dir.display()
            ),
        ));
    }

    collected.sort_by(|a, b| a.0.cmp(&b.0));

    let mut subjects = Vec::with_capacity(collected.len());
    let mut linked_sboms: Vec<(String, String)> = Vec::new();
    let mut fingerprint_material = String::new();
    fingerprint_material.push_str(&request.repo_uri);
    fingerprint_material.push('\n');
    fingerprint_material.push_str(&request.commit_sha.to_ascii_lowercase());
    fingerprint_material.push('\n');

    for (rel_path, full_path) in collected {
        let bytes = fs::read(&full_path).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to read staged file `{}`", full_path.display()),
            )
            .with_source(err)
        })?;
        let digest_hex = sha256_hex(&bytes);
        fingerprint_material.push_str(&rel_path);
        fingerprint_material.push('=');
        fingerprint_material.push_str(&digest_hex);
        fingerprint_material.push('\n');

        let filename = rel_path.rsplit('/').next().unwrap_or(rel_path.as_str());
        if filename.eq_ignore_ascii_case("sbom.spdx.json") {
            linked_sboms.push((rel_path.clone(), digest_hex.clone()));
        }

        let mut digest = BTreeMap::new();
        digest.insert(String::from("sha256"), digest_hex);
        subjects.push(SlsaSubject {
            name: rel_path,
            digest,
        });
    }

    let normalized_commit = request.commit_sha.to_ascii_lowercase();
    let mut resolved_dependencies = Vec::with_capacity(1 + linked_sboms.len());

    let mut source_digest = BTreeMap::new();
    source_digest.insert(String::from("gitCommit"), normalized_commit.clone());
    resolved_dependencies.push(SlsaResourceDescriptor {
        uri: format!("git+{}", request.repo_uri),
        name: None,
        digest: source_digest,
        media_type: None,
    });

    for (sbom_rel, sbom_sha256) in linked_sboms {
        let mut sbom_digest = BTreeMap::new();
        sbom_digest.insert(String::from("sha256"), sbom_sha256);
        resolved_dependencies.push(SlsaResourceDescriptor {
            uri: format!("file://{sbom_rel}"),
            name: Some(sbom_rel),
            digest: sbom_digest,
            media_type: Some(String::from("application/spdx+json")),
        });
    }

    resolved_dependencies.sort_by(|a, b| a.uri.cmp(&b.uri).then_with(|| a.name.cmp(&b.name)));

    let invocation_digest = sha256_hex(fingerprint_material.as_bytes());
    let invocation_id = format!("forge-pack:{}", &invocation_digest[..16]);

    let mut builder_version = BTreeMap::new();
    builder_version.insert(
        String::from("forge-pack"),
        String::from(env!("CARGO_PKG_VERSION")),
    );
    builder_version.insert(String::from("rustc"), request.rustc_version.clone());

    Ok(SlsaProvenanceStatement {
        statement_type: String::from(IN_TOTO_STATEMENT_TYPE),
        subject: subjects,
        predicate_type: String::from(SLSA_PROVENANCE_PREDICATE_TYPE),
        predicate: SlsaProvenancePredicate {
            build_definition: SlsaBuildDefinition {
                build_type: String::from(SLSA_BUILD_TYPE),
                external_parameters: SlsaExternalParameters {
                    repository: request.repo_uri.clone(),
                    commit_sha: normalized_commit,
                    license_spdx: request.license_spdx.clone(),
                },
                internal_parameters: SlsaInternalParameters {
                    rustc_version: request.rustc_version.clone(),
                    pack_version: String::from(env!("CARGO_PKG_VERSION")),
                },
                resolved_dependencies,
            },
            run_details: SlsaRunDetails {
                builder: SlsaBuilder {
                    id: request.builder_id.clone(),
                    version: builder_version,
                },
                metadata: SlsaBuildMetadata { invocation_id },
            },
        },
    })
}

/// Serializes an [`SlsaProvenanceStatement`] into canonical pretty-printed, LF-terminated
/// JSON.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] if JSON serialization fails.
pub fn render_slsa_provenance_json(
    statement: &SlsaProvenanceStatement,
) -> Result<String, PackError> {
    let mut json = serde_json::to_string_pretty(statement).map_err(|err| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "failed to serialize SLSA Provenance v1.0 statement to JSON",
        )
        .with_source(err)
    })?;
    json.push('\n');
    Ok(json)
}

/// Generates a deterministic SLSA Provenance v1.0 statement and returns both the structured
/// [`SlsaProvenanceStatement`] and its canonical reproducible JSON text.
///
/// # Errors
///
/// Propagates errors from [`generate_slsa_provenance`] and [`render_slsa_provenance_json`].
pub fn generate_slsa_provenance_json(
    request: &ProvenanceRequest,
) -> Result<(SlsaProvenanceStatement, String), PackError> {
    let statement = generate_slsa_provenance(request)?;
    let json = render_slsa_provenance_json(&statement)?;
    Ok((statement, json))
}

/// Verifies a staged bundle directory against an in-toto v1 / SLSA Provenance v1.0 JSON
/// attestation.
///
/// Strictly validates:
/// 1. Valid JSON matching [`SlsaProvenanceStatement`].
/// 2. `_type == "https://in-toto.io/Statement/v1"` and
///    `predicateType == "https://slsa.dev/provenance/v1"`.
/// 3. Non-empty, deduplicated subject list where every `subject.name` passes path
///    hardening ([`normalize_archive_path`], rejecting `../`, absolute drive paths `C:\`,
///    UNC `\\server\share`, Windows Alternate Data Streams `file.txt:evil`, and control
///    characters) and every `digest.sha256` is a valid lowercase 64-char hex digest.
/// 4. Every attested subject exists on disk and matches its SHA-256 digest (compared in
///    constant time via [`ct_eq_bytes`]), with any missing, extra, or tampered files
///    reported deterministically in [`ProvenanceVerifyReport`].
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] on malformed JSON, invalid envelope URIs,
/// unsafe subject paths, duplicate subjects, invalid digests, or a non-directory
/// `staged_dir`. Returns [`ERR_PACK_IO`] on filesystem read failures.
pub fn verify_slsa_provenance(
    staged_dir: &Path,
    provenance_json: &str,
) -> Result<ProvenanceVerifyReport, PackError> {
    let expected_subjects = parse_and_validate_provenance_subjects(provenance_json)?;

    if !staged_dir.is_dir() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "staged directory does not exist or is not a directory: {}",
                staged_dir.display()
            ),
        ));
    }

    let mut disk_entries = Vec::new();
    collect_files_recursive(staged_dir, staged_dir, &mut disk_entries)?;
    disk_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut disk_map: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (rel_path, full_path) in disk_entries {
        disk_map.insert(rel_path, full_path);
    }

    let mut verified_count = 0_usize;
    let mut missing_files = Vec::new();
    let mut tampered_files = Vec::new();

    for (rel_path, expected_sha) in &expected_subjects {
        let Some(full_path) = disk_map.get(rel_path) else {
            missing_files.push(rel_path.clone());
            continue;
        };
        let bytes = fs::read(full_path).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to read staged file `{}`", full_path.display()),
            )
            .with_source(err)
        })?;
        let actual_sha = sha256_hex(&bytes);
        if ct_eq_bytes(actual_sha.as_bytes(), expected_sha.as_bytes()) {
            verified_count += 1;
        } else {
            tampered_files.push(TamperedSubject {
                path: rel_path.clone(),
                expected_sha256: expected_sha.clone(),
                actual_sha256: actual_sha,
            });
        }
    }

    let expected_keys: BTreeSet<&str> = expected_subjects.keys().map(String::as_str).collect();
    let extra_files: Vec<String> = disk_map
        .keys()
        .filter(|path| !expected_keys.contains(path.as_str()))
        .cloned()
        .collect();

    let verified = missing_files.is_empty() && extra_files.is_empty() && tampered_files.is_empty();

    Ok(ProvenanceVerifyReport {
        staged_dir: staged_dir.display().to_string(),
        subject_count: expected_subjects.len(),
        verified_count,
        missing_files,
        extra_files,
        tampered_files,
        verified,
    })
}

fn parse_and_validate_provenance_subjects(
    provenance_json: &str,
) -> Result<BTreeMap<String, String>, PackError> {
    let statement: SlsaProvenanceStatement =
        serde_json::from_str(provenance_json).map_err(|err| {
            ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                "failed to parse SLSA Provenance v1.0 JSON statement",
            )
            .with_source(err)
        })?;

    if statement.statement_type != IN_TOTO_STATEMENT_TYPE {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "unsupported in-toto statement `_type` `{}` (expected `{IN_TOTO_STATEMENT_TYPE}`)",
                statement.statement_type
            ),
        ));
    }
    if statement.predicate_type != SLSA_PROVENANCE_PREDICATE_TYPE {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "unsupported SLSA `predicateType` `{}` (expected `{SLSA_PROVENANCE_PREDICATE_TYPE}`)",
                statement.predicate_type
            ),
        ));
    }
    if statement.subject.is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "SLSA provenance statement must contain at least one subject",
        ));
    }

    // Validate ALL subject paths & digests BEFORE touching the filesystem so path
    // traversal, UNC paths, drive letters, and Windows ADS names are always rejected.
    let mut expected_subjects: BTreeMap<String, String> = BTreeMap::new();
    for subject in &statement.subject {
        let normalized = normalize_archive_path(&subject.name).map_err(|err| {
            ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!(
                    "unsafe subject path `{}` in SLSA provenance statement",
                    subject.name
                ),
            )
            .with_source(err)
        })?;
        if normalized != subject.name {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!(
                    "non-canonical subject path `{}` (expected `{normalized}`)",
                    subject.name
                ),
            ));
        }
        let Some(sha256) = subject.digest.get("sha256") else {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!("subject `{normalized}` is missing a `sha256` digest"),
            ));
        };
        if !is_valid_sha256_hex(sha256) {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!("subject `{normalized}` has invalid SHA-256 digest `{sha256}`"),
            ));
        }
        if expected_subjects
            .insert(normalized.clone(), sha256.clone())
            .is_some()
        {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!("duplicate subject path `{normalized}` in SLSA provenance statement"),
            ));
        }
    }

    Ok(expected_subjects)
}

fn validate_provenance_request(request: &ProvenanceRequest) -> Result<(), PackError> {
    if !request.staged_dir.is_dir() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "staged directory does not exist or is not a directory: {}",
                request.staged_dir.display()
            ),
        ));
    }
    validate_non_empty_field("repo_uri", &request.repo_uri)?;
    validate_non_empty_field("builder_id", &request.builder_id)?;
    validate_non_empty_field("rustc_version", &request.rustc_version)?;
    validate_non_empty_field("license_spdx", &request.license_spdx)?;

    let sha = request.commit_sha.as_str();
    if !(7..=64).contains(&sha.len()) || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("invalid commit_sha `{sha}` (expected 7..=64 hexadecimal characters)"),
        ));
    }
    Ok(())
}

fn validate_non_empty_field(field: &str, value: &str) -> Result<(), PackError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("provenance `{field}` must be non-empty and free of control characters"),
        ));
    }
    Ok(())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
