//! Pure-safe, deterministic POSIX USTAR `.tar` archiver and hardened extractor.
//!
//! # Reproducibility Guarantees
//!
//! [`pack_reproducible_tar`] produces bit-for-bit identical archives (identical SHA-256)
//! for identical directory contents because:
//! - Files are enumerated recursively and sorted in deterministic lexicographical POSIX
//!   relative-path order (`/` separators).
//! - Every USTAR header normalizes `mtime = 0`, `uid = 0`, `gid = 0`, `uname = ""`,
//!   `gname = ""`, and file mode `0644`.
//! - Every header uses POSIX.1-1988 USTAR magic `"ustar\0"`, version `"00"`, and exact
//!   unsigned octal header checksums.
//!
//! # Extraction Hardening
//!
//! [`extract_tar_hardened`] validates the entire archive before writing any file to disk:
//! - Verifies every 512-byte USTAR header checksum.
//! - Accepts only regular files (`'0'` / `'\0'`) and directories (`'5'`), rejecting
//!   symlinks, hardlinks, device nodes, FIFOs, and non-empty link targets.
//! - Rejects path traversal (`..`), absolute paths, UNC paths, Windows drive prefixes
//!   (`C:`), Windows Alternate Data Streams (`file:ads`), embedded NUL bytes, control
//!   characters, and duplicate entries.
//! - Enforces `TarExtractLimits` (`max_files` and `max_total_bytes`) to defeat tar bombs.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError};
use forge_security::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::{ERR_PACK_INVALID_ARGUMENT, ERR_PACK_IO, PackError};

/// Error code for malformed, checksum-corrupted, or security-rejected `.tar` archives.
pub const ERR_PACK_INVALID_TAR: ErrorCode = ErrorCode::new(ErrorDomain::Tooling, 206);

/// Standard POSIX USTAR block size in bytes.
pub const TAR_BLOCK_SIZE: usize = 512;

/// POSIX.1-1988 USTAR magic bytes (`"ustar\0"`).
pub const USTAR_MAGIC: &[u8; 6] = b"ustar\0";

/// POSIX.1-1988 USTAR version bytes (`"00"`).
pub const USTAR_VERSION: &[u8; 2] = b"00";

/// Normalized POSIX mode written for regular files in reproducible `.tar` archives (`0644`).
pub const REPRODUCIBLE_FILE_MODE: u32 = 0o644;

/// Normalized POSIX mode written for directories in USTAR headers (`0755`).
pub const REPRODUCIBLE_DIR_MODE: u32 = 0o755;

/// Default maximum number of files permitted by [`TarExtractLimits::default`].
pub const DEFAULT_MAX_EXTRACT_FILES: usize = 10_000;

/// Default maximum total extracted bytes permitted by [`TarExtractLimits::default`] (512 MiB).
pub const DEFAULT_MAX_EXTRACT_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum file payload size representable in standard 11-digit octal USTAR headers (8 GiB - 1).
pub const MAX_USTAR_FILE_SIZE: u64 = 0o77_777_777_777;

const HEADER_NAME_OFFSET: usize = 0;
const HEADER_NAME_LEN: usize = 100;
const HEADER_MODE_OFFSET: usize = 100;
const HEADER_UID_OFFSET: usize = 108;
const HEADER_GID_OFFSET: usize = 116;
const HEADER_SIZE_OFFSET: usize = 124;
const HEADER_MTIME_OFFSET: usize = 136;
const HEADER_CHKSUM_OFFSET: usize = 148;
const HEADER_CHKSUM_LEN: usize = 8;
const HEADER_TYPEFLAG_OFFSET: usize = 156;
const HEADER_LINKNAME_OFFSET: usize = 157;
const HEADER_LINKNAME_LEN: usize = 100;
const HEADER_MAGIC_OFFSET: usize = 257;
const HEADER_VERSION_OFFSET: usize = 263;
const HEADER_DEVMAJOR_OFFSET: usize = 329;
const HEADER_DEVMINOR_OFFSET: usize = 337;
const HEADER_PREFIX_OFFSET: usize = 345;
const HEADER_PREFIX_LEN: usize = 155;

/// Resource limits enforced by [`extract_tar_hardened`] to defeat decompression/tar bombs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TarExtractLimits {
    /// Maximum number of regular files permitted in the archive.
    pub max_files: usize,
    /// Maximum cumulative extracted file payload bytes permitted across the archive.
    pub max_total_bytes: u64,
}

impl Default for TarExtractLimits {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_EXTRACT_FILES,
            max_total_bytes: DEFAULT_MAX_EXTRACT_BYTES,
        }
    }
}

impl TarExtractLimits {
    /// Constructs explicit extraction limits (`max_files` and `max_total_bytes`).
    pub const fn new(max_files: usize, max_total_bytes: u64) -> Self {
        Self {
            max_files,
            max_total_bytes,
        }
    }
}

/// Summary returned by [`pack_reproducible_tar`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TarPackSummary {
    /// Source directory that was archived.
    pub source_dir: String,
    /// Output `.tar` file path written to disk.
    pub output_path: String,
    /// Number of regular files written into the archive.
    pub file_count: usize,
    /// Sum of raw file payload bytes across all archived files.
    pub total_payload_bytes: u64,
    /// Total byte length of the emitted `.tar` archive (multiple of 512).
    pub archive_bytes: u64,
    /// Lowercase hexadecimal SHA-256 digest of the emitted `.tar` archive.
    pub archive_sha256: String,
    /// Deterministic sorted POSIX relative paths archived.
    pub entries: Vec<String>,
}

/// Summary returned by [`extract_tar_hardened`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TarExtractSummary {
    /// Input `.tar` file path read from disk.
    pub archive_path: String,
    /// Destination directory where verified contents were extracted.
    pub dest_dir: String,
    /// Deterministic sorted POSIX relative paths of extracted regular files.
    pub extracted_files: Vec<String>,
    /// Deterministic sorted POSIX relative paths of explicit directory entries extracted.
    pub extracted_directories: Vec<String>,
    /// Total number of regular-file payload bytes written.
    pub total_bytes_extracted: u64,
    /// Lowercase hexadecimal SHA-256 digest of the verified `.tar` archive.
    pub archive_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValidatedEntryKind {
    File,
    Directory,
}

#[derive(Debug)]
struct ValidatedTarEntry<'a> {
    path: String,
    kind: ValidatedEntryKind,
    payload: &'a [u8],
}

/// Computes the POSIX USTAR unsigned byte-sum checksum for a 512-byte header block,
/// treating the 8-byte checksum field (`148..156`) as ASCII spaces (`0x20`).
pub fn compute_tar_checksum(header: &[u8; TAR_BLOCK_SIZE]) -> u32 {
    let mut sum: u32 = 0;
    for (idx, &byte) in header.iter().enumerate() {
        let effective =
            if (HEADER_CHKSUM_OFFSET..HEADER_CHKSUM_OFFSET + HEADER_CHKSUM_LEN).contains(&idx) {
                b' '
            } else {
                byte
            };
        sum = sum.saturating_add(u32::from(effective));
    }
    sum
}

/// Builds a deterministic, normalized POSIX.1-1988 USTAR 512-byte header block.
///
/// Normalizes `mtime = 0`, `uid = 0`, `gid = 0`, `uname = ""`, `gname = ""`,
/// `magic = "ustar\0"`, `version = "00"`, and computes the exact unsigned octal checksum.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] if `rel_path` violates safe POSIX relative path
/// rules, cannot fit in USTAR `prefix` (155 bytes) + `name` (100 bytes), or `size` exceeds
/// [`MAX_USTAR_FILE_SIZE`].
pub fn build_ustar_header(
    rel_path: &str,
    size: u64,
    mode: u32,
    typeflag: u8,
) -> Result<[u8; TAR_BLOCK_SIZE], PackError> {
    let normalized = validate_tar_entry_path(rel_path, typeflag == b'5')?;
    let (prefix, name) = split_ustar_path(&normalized)?;

    if size > MAX_USTAR_FILE_SIZE {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("file `{normalized}` size ({size}) exceeds 8 GiB USTAR limit"),
        ));
    }

    let mut header = [0_u8; TAR_BLOCK_SIZE];
    header[HEADER_NAME_OFFSET..HEADER_NAME_OFFSET + name.len()].copy_from_slice(name.as_bytes());
    write_octal_field(
        &mut header[HEADER_MODE_OFFSET..HEADER_MODE_OFFSET + 8],
        u64::from(mode & 0o7777),
    );
    write_octal_field(&mut header[HEADER_UID_OFFSET..HEADER_UID_OFFSET + 8], 0);
    write_octal_field(&mut header[HEADER_GID_OFFSET..HEADER_GID_OFFSET + 8], 0);
    write_octal_field(
        &mut header[HEADER_SIZE_OFFSET..HEADER_SIZE_OFFSET + 12],
        size,
    );
    write_octal_field(
        &mut header[HEADER_MTIME_OFFSET..HEADER_MTIME_OFFSET + 12],
        0,
    );
    header[HEADER_CHKSUM_OFFSET..HEADER_CHKSUM_OFFSET + HEADER_CHKSUM_LEN]
        .copy_from_slice(b"        ");
    header[HEADER_TYPEFLAG_OFFSET] = typeflag;
    header[HEADER_MAGIC_OFFSET..HEADER_MAGIC_OFFSET + 6].copy_from_slice(USTAR_MAGIC);
    header[HEADER_VERSION_OFFSET..HEADER_VERSION_OFFSET + 2].copy_from_slice(USTAR_VERSION);
    write_octal_field(
        &mut header[HEADER_DEVMAJOR_OFFSET..HEADER_DEVMAJOR_OFFSET + 8],
        0,
    );
    write_octal_field(
        &mut header[HEADER_DEVMINOR_OFFSET..HEADER_DEVMINOR_OFFSET + 8],
        0,
    );
    if !prefix.is_empty() {
        header[HEADER_PREFIX_OFFSET..HEADER_PREFIX_OFFSET + prefix.len()]
            .copy_from_slice(prefix.as_bytes());
    }

    let checksum = compute_tar_checksum(&header);
    let chk_str = format!("{checksum:06o}\0 ");
    header[HEADER_CHKSUM_OFFSET..HEADER_CHKSUM_OFFSET + HEADER_CHKSUM_LEN]
        .copy_from_slice(chk_str.as_bytes());

    Ok(header)
}

/// Validates a POSIX `.tar` entry path against traversal, absolute paths, Windows drive
/// prefixes, UNC paths, Alternate Data Streams (`file:ads`), NUL bytes, and control chars.
///
/// Returns the canonical forward-slash relative path on success.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_TAR`] if any security rule is violated.
pub fn validate_tar_entry_path(raw: &str, is_dir: bool) -> Result<String, PackError> {
    if raw.is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            "tar entry path must not be empty",
        ));
    }
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("tar entry path contains NUL or control characters: `{raw}`"),
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("tar entry path must be relative (absolute or UNC path rejected): `{raw}`"),
        ));
    }
    if raw.contains(':') {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!(
                "tar entry path contains forbidden colon (drive prefix or Windows ADS rejected): `{raw}`"
            ),
        ));
    }
    if raw.contains('\\') {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("tar entry path contains forbidden backslash separator: `{raw}`"),
        ));
    }

    let trimmed = if is_dir {
        raw.strip_suffix('/').unwrap_or(raw)
    } else {
        if raw.ends_with('/') {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_TAR,
                format!("regular file tar entry must not end with `/`: `{raw}`"),
            ));
        }
        raw
    };

    if trimmed.is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("tar entry path resolves to empty root: `{raw}`"),
        ));
    }

    let mut segments = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_TAR,
                format!("tar entry path contains unsafe segment: `{raw}`"),
            ));
        }
        segments.push(segment);
    }

    Ok(segments.join("/"))
}

/// Packs all regular files under `src_dir` into a bit-for-bit reproducible POSIX USTAR
/// `.tar` archive at `out_tar_path`.
///
/// Files are enumerated recursively, normalized to forward-slash POSIX relative paths,
/// sorted lexicographically, and written with normalized metadata (`mtime = 0`, `uid = 0`,
/// `gid = 0`, `uname = ""`, `gname = ""`, mode `0644`). Symlinks inside `src_dir` are
/// rejected to prevent traversal outside the source tree.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] if `src_dir` is not a directory, contains
/// symlinks, or contains paths unsupported by POSIX USTAR; returns [`ERR_PACK_IO`] on
/// filesystem I/O failures.
pub fn pack_reproducible_tar(
    src_dir: &Path,
    out_tar_path: &Path,
) -> Result<TarPackSummary, PackError> {
    let meta = fs::symlink_metadata(src_dir).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to inspect source directory `{}`", src_dir.display()),
        )
        .with_source(err)
    })?;
    if !meta.is_dir() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "tar source path is not a directory: `{}`",
                src_dir.display()
            ),
        ));
    }

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    collect_files_deterministic(src_dir, src_dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut seen = BTreeSet::new();
    let mut archive: Vec<u8> = Vec::new();
    let mut entries: Vec<String> = Vec::with_capacity(files.len());
    let mut total_payload_bytes: u64 = 0;

    for (rel_path, abs_path) in files {
        if !seen.insert(rel_path.clone()) {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!("duplicate normalized tar entry path: `{rel_path}`"),
            ));
        }

        let payload = fs::read(&abs_path).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to read source file `{}`", abs_path.display()),
            )
            .with_source(err)
        })?;
        let payload_len = u64::try_from(payload.len()).map_err(|_| {
            ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!("file `{rel_path}` length exceeds u64"),
            )
        })?;

        let header = build_ustar_header(&rel_path, payload_len, REPRODUCIBLE_FILE_MODE, b'0')?;
        archive.extend_from_slice(&header);
        archive.extend_from_slice(&payload);

        let remainder = payload.len() % TAR_BLOCK_SIZE;
        if remainder != 0 {
            let pad = TAR_BLOCK_SIZE - remainder;
            archive.resize(archive.len() + pad, 0);
        }

        total_payload_bytes = total_payload_bytes
            .checked_add(payload_len)
            .ok_or_else(|| {
                ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "total tar payload size overflow")
            })?;
        entries.push(rel_path);
    }

    // Standard POSIX end-of-archive marker: two consecutive 512-byte zero blocks.
    archive.resize(archive.len() + TAR_BLOCK_SIZE * 2, 0);

    if let Some(parent) = out_tar_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to create output directory `{}`", parent.display()),
            )
            .with_source(err)
        })?;
    }

    fs::write(out_tar_path, &archive).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to write tar archive `{}`", out_tar_path.display()),
        )
        .with_source(err)
    })?;

    let archive_sha256 = sha256_hex(&archive);
    let archive_bytes = u64::try_from(archive.len()).unwrap_or(u64::MAX);

    Ok(TarPackSummary {
        source_dir: src_dir.display().to_string(),
        output_path: out_tar_path.display().to_string(),
        file_count: entries.len(),
        total_payload_bytes,
        archive_bytes,
        archive_sha256,
        entries,
    })
}

/// Validates and extracts a POSIX USTAR `.tar` archive at `tar_path` into `dest_dir`
/// under strict security hardening and resource limits (`limits`).
///
/// The entire archive is validated in memory before any directory or file is created on
/// disk, so checksum mismatches, disallowed entry types (symlinks/hardlinks/devices),
/// unsafe paths, or resource-limit breaches leave `dest_dir` untouched.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_TAR`] on corrupted checksums, truncated blocks, disallowed
/// `typeflag`s, unsafe paths, or limit violations; returns [`ERR_PACK_IO`] on filesystem
/// read/write errors.
pub fn extract_tar_hardened(
    tar_path: &Path,
    dest_dir: &Path,
    limits: TarExtractLimits,
) -> Result<TarExtractSummary, PackError> {
    let bytes = fs::read(tar_path).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to read tar archive `{}`", tar_path.display()),
        )
        .with_source(err)
    })?;

    let archive_sha256 = sha256_hex(&bytes);
    let (validated_entries, total_bytes_extracted) = parse_and_validate_tar(&bytes, limits)?;

    fs::create_dir_all(dest_dir).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!(
                "failed to create extraction directory `{}`",
                dest_dir.display()
            ),
        )
        .with_source(err)
    })?;

    let mut extracted_files = Vec::new();
    let mut extracted_directories = Vec::new();

    for entry in validated_entries {
        let target_path = join_safe_dest(dest_dir, &entry.path)?;
        match entry.kind {
            ValidatedEntryKind::Directory => {
                fs::create_dir_all(&target_path).map_err(|err| {
                    ForgeError::new(
                        ERR_PACK_IO,
                        format!("failed to create directory `{}`", target_path.display()),
                    )
                    .with_source(err)
                })?;
                extracted_directories.push(entry.path);
            }
            ValidatedEntryKind::File => {
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent).map_err(|err| {
                        ForgeError::new(
                            ERR_PACK_IO,
                            format!("failed to create parent directory `{}`", parent.display()),
                        )
                        .with_source(err)
                    })?;
                }
                ensure_not_existing_symlink(&target_path)?;
                fs::write(&target_path, entry.payload).map_err(|err| {
                    ForgeError::new(
                        ERR_PACK_IO,
                        format!("failed to write extracted file `{}`", target_path.display()),
                    )
                    .with_source(err)
                })?;
                extracted_files.push(entry.path);
            }
        }
    }

    extracted_files.sort();
    extracted_directories.sort();

    Ok(TarExtractSummary {
        archive_path: tar_path.display().to_string(),
        dest_dir: dest_dir.display().to_string(),
        extracted_files,
        extracted_directories,
        total_bytes_extracted,
        archive_sha256,
    })
}

fn parse_and_validate_tar(
    bytes: &[u8],
    limits: TarExtractLimits,
) -> Result<(Vec<ValidatedTarEntry<'_>>, u64), PackError> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(TAR_BLOCK_SIZE) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!(
                "tar archive size ({} bytes) must be a non-zero multiple of {TAR_BLOCK_SIZE}",
                bytes.len()
            ),
        ));
    }

    let mut cursor = 0_usize;
    let mut entries = Vec::new();
    let mut seen_paths = BTreeSet::new();
    let mut file_count = 0_usize;
    let mut total_bytes = 0_u64;
    let mut saw_end_marker = false;

    while cursor < bytes.len() {
        let block = &bytes[cursor..cursor + TAR_BLOCK_SIZE];
        if block.iter().all(|&b| b == 0) {
            validate_trailing_zero_blocks(&bytes[cursor..])?;
            saw_end_marker = true;
            break;
        }

        let header: &[u8; TAR_BLOCK_SIZE] = block.try_into().map_err(|_| {
            ForgeError::new(
                ERR_PACK_INVALID_TAR,
                "internal tar block slice length error",
            )
        })?;

        verify_header_checksum(header, cursor)?;
        let kind = parse_typeflag(header, cursor)?;
        let rel_path =
            extract_and_validate_entry_path(header, kind == ValidatedEntryKind::Directory)?;

        if !seen_paths.insert(rel_path.clone()) {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_TAR,
                format!("duplicate tar entry path: `{rel_path}`"),
            ));
        }

        let size = parse_entry_size(header, kind, &rel_path, cursor)?;
        if kind == ValidatedEntryKind::File {
            enforce_extract_limits(size, limits, &mut file_count, &mut total_bytes)?;
        }

        let (payload, next_cursor) = slice_entry_payload(bytes, cursor, size, &rel_path)?;
        entries.push(ValidatedTarEntry {
            path: rel_path,
            kind,
            payload,
        });
        cursor = next_cursor;
    }

    if !saw_end_marker {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            "tar archive missing 1024-byte zero end-of-archive terminator",
        ));
    }

    Ok((entries, total_bytes))
}

fn parse_entry_size(
    header: &[u8; TAR_BLOCK_SIZE],
    kind: ValidatedEntryKind,
    rel_path: &str,
    cursor: usize,
) -> Result<u64, PackError> {
    let size = parse_octal_field(
        &header[HEADER_SIZE_OFFSET..HEADER_SIZE_OFFSET + 12],
        "size",
        cursor,
    )?;
    if kind == ValidatedEntryKind::Directory && size != 0 {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("directory tar entry `{rel_path}` must have size 0 (found {size})"),
        ));
    }
    Ok(size)
}

fn enforce_extract_limits(
    size: u64,
    limits: TarExtractLimits,
    file_count: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), PackError> {
    *file_count = file_count
        .checked_add(1)
        .ok_or_else(|| ForgeError::new(ERR_PACK_INVALID_TAR, "tar archive file count overflow"))?;
    if *file_count > limits.max_files {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!(
                "tar archive exceeds max_files limit ({} > {})",
                *file_count, limits.max_files
            ),
        ));
    }

    *total_bytes = total_bytes
        .checked_add(size)
        .ok_or_else(|| ForgeError::new(ERR_PACK_INVALID_TAR, "tar archive total bytes overflow"))?;
    if *total_bytes > limits.max_total_bytes {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!(
                "tar archive exceeds max_total_bytes limit ({} > {})",
                *total_bytes, limits.max_total_bytes
            ),
        ));
    }
    Ok(())
}

fn slice_entry_payload<'a>(
    bytes: &'a [u8],
    cursor: usize,
    size: u64,
    rel_path: &str,
) -> Result<(&'a [u8], usize), PackError> {
    let size_usize = usize::try_from(size).map_err(|_| {
        ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("tar entry `{rel_path}` size ({size}) exceeds host address space"),
        )
    })?;
    let payload_start = cursor + TAR_BLOCK_SIZE;
    let payload_end = payload_start
        .checked_add(size_usize)
        .ok_or_else(|| ForgeError::new(ERR_PACK_INVALID_TAR, "tar payload offset overflow"))?;
    let padded_blocks_len = round_up_to_block(size_usize)?;
    let next_cursor = payload_start
        .checked_add(padded_blocks_len)
        .ok_or_else(|| ForgeError::new(ERR_PACK_INVALID_TAR, "tar next header offset overflow"))?;
    if next_cursor > bytes.len() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("truncated tar payload for entry `{rel_path}`"),
        ));
    }
    Ok((&bytes[payload_start..payload_end], next_cursor))
}

fn validate_trailing_zero_blocks(tail: &[u8]) -> Result<(), PackError> {
    if tail.len() < TAR_BLOCK_SIZE * 2 {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            "tar archive has truncated end-of-archive terminator (expected at least two zero blocks)",
        ));
    }
    if tail.iter().any(|&b| b != 0) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            "tar archive contains non-zero trailing data after end-of-archive block",
        ));
    }
    Ok(())
}

fn verify_header_checksum(header: &[u8; TAR_BLOCK_SIZE], offset: usize) -> Result<(), PackError> {
    let stored = parse_octal_field(
        &header[HEADER_CHKSUM_OFFSET..HEADER_CHKSUM_OFFSET + HEADER_CHKSUM_LEN],
        "chksum",
        offset,
    )?;
    let expected = u64::from(compute_tar_checksum(header));
    if stored != expected {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!(
                "tar header checksum mismatch at offset {offset}: header={stored:06o}, computed={expected:06o}"
            ),
        ));
    }
    Ok(())
}

fn parse_typeflag(
    header: &[u8; TAR_BLOCK_SIZE],
    offset: usize,
) -> Result<ValidatedEntryKind, PackError> {
    let linkname = &header[HEADER_LINKNAME_OFFSET..HEADER_LINKNAME_OFFSET + HEADER_LINKNAME_LEN];
    if linkname.iter().any(|&b| b != 0) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("tar entry at offset {offset} has forbidden non-empty linkname"),
        ));
    }

    match header[HEADER_TYPEFLAG_OFFSET] {
        b'0' | b'\0' => Ok(ValidatedEntryKind::File),
        b'5' => Ok(ValidatedEntryKind::Directory),
        b'1' => Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("hardlink tar entry (typeflag '1') rejected at offset {offset}"),
        )),
        b'2' => Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("symlink tar entry (typeflag '2') rejected at offset {offset}"),
        )),
        b'3' | b'4' | b'6' => Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!(
                "device/FIFO special tar entry (typeflag '{}') rejected at offset {offset}",
                char::from(header[HEADER_TYPEFLAG_OFFSET])
            ),
        )),
        other => Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("unsupported tar typeflag 0x{other:02X} rejected at offset {offset}"),
        )),
    }
}

fn extract_and_validate_entry_path(
    header: &[u8; TAR_BLOCK_SIZE],
    is_dir: bool,
) -> Result<String, PackError> {
    let name = read_header_string(
        &header[HEADER_NAME_OFFSET..HEADER_NAME_OFFSET + HEADER_NAME_LEN],
        "name",
    )?;
    let prefix = read_header_string(
        &header[HEADER_PREFIX_OFFSET..HEADER_PREFIX_OFFSET + HEADER_PREFIX_LEN],
        "prefix",
    )?;

    let combined = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    };
    validate_tar_entry_path(&combined, is_dir)
}

fn read_header_string<'a>(field: &'a [u8], field_name: &str) -> Result<&'a str, PackError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    // Reject embedded NUL smuggling (any non-NUL bytes appearing after the first NUL byte).
    if field[end..].iter().any(|&b| b != 0) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("tar header `{field_name}` field contains embedded NUL byte"),
        ));
    }
    core::str::from_utf8(&field[..end]).map_err(|err| {
        ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("tar header `{field_name}` field is not valid UTF-8"),
        )
        .with_source(err)
    })
}

fn parse_octal_field(field: &[u8], field_name: &str, offset: usize) -> Result<u64, PackError> {
    let trimmed_bytes: Vec<u8> = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ' || b == 0)
        .take_while(|&b| b != 0 && b != b' ')
        .collect();

    if trimmed_bytes.is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!("tar header `{field_name}` field is empty at offset {offset}"),
        ));
    }

    let mut value = 0_u64;
    for byte in trimmed_bytes {
        if !(b'0'..=b'7').contains(&byte) {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_TAR,
                format!(
                    "tar header `{field_name}` contains non-octal byte 0x{byte:02X} at offset {offset}"
                ),
            ));
        }
        value = value
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(byte - b'0')))
            .ok_or_else(|| {
                ForgeError::new(
                    ERR_PACK_INVALID_TAR,
                    format!("tar header `{field_name}` octal value overflow at offset {offset}"),
                )
            })?;
    }

    Ok(value)
}

fn write_octal_field(dest: &mut [u8], value: u64) {
    let digits = dest.len().saturating_sub(1);
    let formatted = format!("{value:0digits$o}");
    let bytes = formatted.as_bytes();
    let copy_len = bytes.len().min(digits);
    dest[..copy_len].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    dest[digits] = 0;
}

fn split_ustar_path(path: &str) -> Result<(&str, &str), PackError> {
    if path.len() <= HEADER_NAME_LEN {
        return Ok(("", path));
    }
    if path.len() > HEADER_PREFIX_LEN + 1 + HEADER_NAME_LEN {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("path exceeds POSIX USTAR 256-byte limit: `{path}`"),
        ));
    }
    let max_split = path.len().min(HEADER_PREFIX_LEN);
    for idx in (1..=max_split).rev() {
        if path.as_bytes().get(idx) == Some(&b'/') {
            let prefix = &path[..idx];
            let name = &path[idx + 1..];
            if !name.is_empty() && name.len() <= HEADER_NAME_LEN {
                return Ok((prefix, name));
            }
        }
    }
    Err(ForgeError::new(
        ERR_PACK_INVALID_ARGUMENT,
        format!("path cannot be split into POSIX USTAR prefix/name fields: `{path}`"),
    ))
}

fn round_up_to_block(size: usize) -> Result<usize, PackError> {
    let rem = size % TAR_BLOCK_SIZE;
    if rem == 0 {
        Ok(size)
    } else {
        size.checked_add(TAR_BLOCK_SIZE - rem).ok_or_else(|| {
            ForgeError::new(ERR_PACK_INVALID_TAR, "tar block alignment size overflow")
        })
    }
}

fn collect_files_deterministic(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), PackError> {
    let read_dir = fs::read_dir(current).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to read directory `{}`", current.display()),
        )
        .with_source(err)
    })?;

    let mut children: Vec<PathBuf> = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to enumerate directory `{}`", current.display()),
            )
            .with_source(err)
        })?;
        children.push(entry.path());
    }
    children.sort();

    for path in children {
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
                    "symlinks are not permitted in reproducible tar archives: `{}`",
                    path.display()
                ),
            ));
        }

        if meta.is_dir() {
            collect_files_deterministic(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).map_err(|err| {
                ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("failed to compute relative path for `{}`", path.display()),
                )
                .with_source(err)
            })?;
            let rel_posix = path_to_posix_string(rel)?;
            let validated = validate_tar_entry_path(&rel_posix, false)?;
            out.push((validated, path));
        } else {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!(
                    "unsupported special filesystem object in tar source: `{}`",
                    path.display()
                ),
            ));
        }
    }

    Ok(())
}

fn path_to_posix_string(rel: &Path) -> Result<String, PackError> {
    let mut parts = Vec::new();
    for component in rel.components() {
        let s = component.as_os_str().to_str().ok_or_else(|| {
            ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!("non-UTF-8 path component in `{}`", rel.display()),
            )
        })?;
        parts.push(s);
    }
    Ok(parts.join("/"))
}

fn join_safe_dest(dest_dir: &Path, rel_posix: &str) -> Result<PathBuf, PackError> {
    let mut path = dest_dir.to_path_buf();
    for segment in rel_posix.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_TAR,
                format!("unsafe path segment during extraction: `{rel_posix}`"),
            ));
        }
        path.push(segment);
        ensure_not_existing_symlink(&path)?;
    }
    Ok(path)
}

fn ensure_not_existing_symlink(path: &Path) -> Result<(), PackError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_TAR,
            format!(
                "refusing to traverse or overwrite symlink at `{}`",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ustar_header_normalizes_fields_and_checksum() -> Result<(), PackError> {
        let header = build_ustar_header("bin/forge.exe", 1234, REPRODUCIBLE_FILE_MODE, b'0')?;
        assert_eq!(
            &header[HEADER_MAGIC_OFFSET..HEADER_MAGIC_OFFSET + 6],
            USTAR_MAGIC
        );
        assert_eq!(
            &header[HEADER_VERSION_OFFSET..HEADER_VERSION_OFFSET + 2],
            USTAR_VERSION
        );
        assert_eq!(
            &header[HEADER_MODE_OFFSET..HEADER_MODE_OFFSET + 8],
            b"0000644\0"
        );
        assert_eq!(
            &header[HEADER_UID_OFFSET..HEADER_UID_OFFSET + 8],
            b"0000000\0"
        );
        assert_eq!(
            &header[HEADER_GID_OFFSET..HEADER_GID_OFFSET + 8],
            b"0000000\0"
        );
        assert_eq!(
            &header[HEADER_MTIME_OFFSET..HEADER_MTIME_OFFSET + 12],
            b"00000000000\0"
        );
        assert_eq!(header[HEADER_TYPEFLAG_OFFSET], b'0');
        assert!(header[265..329].iter().all(|&b| b == 0));
        verify_header_checksum(&header, 0)?;
        Ok(())
    }

    #[test]
    fn path_validation_blocks_all_adversarial_patterns() {
        let bad_paths = [
            "",
            "../evil.txt",
            "a/../../evil.txt",
            "./dot.txt",
            "/etc/passwd",
            "\\Windows\\System32\\cmd.exe",
            "\\\\server\\share\\file.txt",
            "C:evil.txt",
            "C:\\Windows\\win.ini",
            "file.txt:hidden_ads",
            "dir/file.txt:Zone.Identifier",
            "bad\0name.txt",
            "bad\nname.txt",
            "trailing/",
        ];
        for bad in bad_paths {
            assert!(
                validate_tar_entry_path(bad, false).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
        assert_eq!(
            validate_tar_entry_path("a/b/c.txt", false).ok().as_deref(),
            Some("a/b/c.txt")
        );
        assert_eq!(
            validate_tar_entry_path("a/b/", true).ok().as_deref(),
            Some("a/b")
        );
    }
}
