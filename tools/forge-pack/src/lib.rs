//! Deterministic Windows 11 packaging, `AppxManifest.xml` generation/validation, and
//! programmatic workspace `unsafe` security auditing for **FORGE**.
//!
//! `forge-pack` sits at Layer 6 (`tools/`) of the FORGE workspace dependency graph.
//! It enforces `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, and zero panic/unwrap
//! workspace lints while reusing [`forge_security::sha256_hex`] and
//! [`forge_security::ct_eq_bytes`] for cryptographic integrity verification.
//!
//! # Provided Capabilities
//!
//! - **Deterministic Portable ZIP Bundles ([`bundle`], [`zip`]):** Pure-Rust stored ZIP
//!   writer and CRC-32 verifier with normalized DOS timestamps (`1980-01-01 00:00:00`) and
//!   sorted entry paths so identical inputs produce byte-for-byte identical archives, paired
//!   with deterministic `SHA256SUMS.txt` manifests.
//! - **Windows 11 `AppxManifest.xml` ([`manifest`]):** Strict schema input validation,
//!   XML-injection-safe escaping, well-formed Windows 11 manifest generation, and structural
//!   manifest verification.
//! - **Programmatic Workspace `unsafe` Auditor ([`audit`]):** Token-accurate Rust scanner
//!   verifying `#![forbid(unsafe_code)]` crates, enforcing the approved FFI/JIT allowlist,
//!   and checking `// SAFETY:` / `# Safety` documentation coverage across all `src/` files.
//! - **CLI (`forge-pack` binary, [`cli`]):** `bundle`, `stage`, `verify`, `extract`, and
//!   `manifest` subcommands with `--json` machine-readable output.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod audit;
pub mod bundle;
pub mod cli;
pub mod diff;
pub mod manifest;
pub mod provenance;
pub mod sbom;
pub mod tar_archive;
pub mod zip;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError};

/// Error type returned by `forge-pack` packaging, provenance, diff, and audit APIs.
pub type PackError = ForgeError;

pub use audit::{
    APPROVED_UNSAFE_CRATES, CrateUnsafeStatus, UnsafeSite, UnsafeSiteKind, WorkspaceUnsafeAudit,
    audit_workspace,
};
pub use bundle::{
    BundleEntryDigest, DirectoryChecksumsReport, DirectoryFileDigest, ExtractBundleReport,
    FORGE_REQUIRED_NOTICE, POLYFORM_NONCOMMERCIAL_URL, PortableBundleReport, PortableBundleSpec,
    SHA256SUMS_HEADER, StageReleaseReport, StageReleaseSpec, VerifyBundleReport,
    VerifyStagedBundleReport, create_portable_bundle, extract_portable_bundle, format_sha256sums,
    parse_sha256sums, stage_release_bundle, validate_license_notice, verify_portable_bundle,
    verify_staged_bundle, write_directory_sha256sums,
};
pub use cli::{
    BundleArgs, CliCommand, CliOutput, DiffArgs, ExtractArgs, ManifestArgs, ProvenanceArgs,
    SbomArgs, StageArgs, TarArgs, UntarArgs, VerifyArgs, execute_command, parse_args,
};
pub use diff::{
    BundleDiffReport, BundleFileSummary, ModifiedBundleFile, diff_staged_bundles,
    format_bundle_diff_human, format_bundle_diff_json,
};
pub use manifest::{
    DEFAULT_MAX_VERSION_TESTED, DEFAULT_MIN_WINDOWS_11_VERSION, ManifestValidationReport,
    MsixManifestSpec, generate_appx_manifest, validate_appx_manifest, xml_escape,
};
pub use provenance::{
    DEFAULT_BUILDER_ID, DEFAULT_REPO_URI, IN_TOTO_STATEMENT_TYPE, ProvenanceRequest,
    ProvenanceVerifyReport, SLSA_BUILD_TYPE, SLSA_PROVENANCE_PREDICATE_TYPE, SlsaBuildDefinition,
    SlsaBuildMetadata, SlsaBuilder, SlsaExternalParameters, SlsaInternalParameters,
    SlsaProvenancePredicate, SlsaProvenanceStatement, SlsaResourceDescriptor, SlsaRunDetails,
    SlsaSubject, TamperedSubject, generate_slsa_provenance, generate_slsa_provenance_json,
    render_slsa_provenance_json, verify_slsa_provenance,
};
pub use sbom::{
    CargoLockDocument, CargoLockPackage, DEFAULT_DETERMINISTIC_TIMESTAMP, DEFAULT_SBOM_FILENAME,
    POLYFORM_SPDX_ID, SPDX_DATA_LICENSE, SPDX_DOCUMENT_ID, SPDX_NOASSERTION, SPDX_VERSION,
    SbomOptions, SpdxChecksum, SpdxCreationInfo, SpdxDocument, SpdxExternalRef, SpdxPackage,
    SpdxRelationship, ThirdPartyNoticeEntry, generate_spdx_sbom, generate_spdx_sbom_json,
    parse_cargo_lock, parse_third_party_notices, render_spdx_sbom_json, validate_iso_utc_timestamp,
};
pub use tar_archive::{
    DEFAULT_MAX_EXTRACT_BYTES, DEFAULT_MAX_EXTRACT_FILES, ERR_PACK_INVALID_TAR,
    MAX_USTAR_FILE_SIZE, REPRODUCIBLE_DIR_MODE, REPRODUCIBLE_FILE_MODE, TAR_BLOCK_SIZE,
    TarExtractLimits, TarExtractSummary, TarPackSummary, USTAR_MAGIC, USTAR_VERSION,
    build_ustar_header, compute_tar_checksum, extract_tar_hardened, pack_reproducible_tar,
    validate_tar_entry_path,
};
pub use zip::{
    FIXED_DOS_DATE, FIXED_DOS_TIME, ZipEntry, crc32_ieee, normalize_archive_path, read_zip_archive,
    write_deterministic_zip,
};

/// Error code for invalid CLI arguments or packaging inputs.
pub const ERR_PACK_INVALID_ARGUMENT: ErrorCode = ErrorCode::new(ErrorDomain::Tooling, 200);

/// Error code for filesystem I/O errors during packaging or verification.
pub const ERR_PACK_IO: ErrorCode = ErrorCode::new(ErrorDomain::Tooling, 201);

/// Error code for malformed, truncated, or CRC-corrupted ZIP archives.
pub const ERR_PACK_INVALID_ZIP: ErrorCode = ErrorCode::new(ErrorDomain::Tooling, 202);

/// Error code for SHA-256 digest mismatch, missing entry, or tampered bundle verification.
pub const ERR_PACK_VERIFICATION_FAILED: ErrorCode = ErrorCode::new(ErrorDomain::Tooling, 203);

/// Error code for invalid MSIX `AppxManifest.xml` specification or schema violation.
pub const ERR_PACK_INVALID_MANIFEST: ErrorCode = ErrorCode::new(ErrorDomain::Tooling, 204);

/// Error code for workspace `unsafe` policy audit violations.
pub const ERR_PACK_AUDIT_VIOLATION: ErrorCode = ErrorCode::new(ErrorDomain::Tooling, 205);
