//! Pure-safe deterministic staged bundle directory diff engine for **FORGE**.
//!
//! Compares two staged release bundle directories (`before_dir` vs `after_dir`) in
//! deterministic lexicographical relative-path order (forward slashes), computing
//! `added`, `removed`, `modified` (with before/after SHA-256 digests and signed byte
//! deltas), and `unchanged_count`, with both human-readable and canonical JSON renderers.

use core::fmt::Write as _;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use forge_foundation::ForgeError;
use forge_security::{ct_eq_bytes, sha256_hex};
use serde::{Deserialize, Serialize};

use crate::bundle::collect_files_recursive;
use crate::{ERR_PACK_INVALID_ARGUMENT, ERR_PACK_IO, PackError};

/// Summary metadata for a single file added to or removed from a staged bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleFileSummary {
    /// Normalized forward-slash relative path inside the staged bundle directory.
    pub path: String,
    /// File length in bytes.
    pub size_bytes: u64,
    /// Lowercase 64-character SHA-256 digest of file contents.
    pub sha256: String,
}

/// Diff record for a file present in both bundles whose SHA-256 digest changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifiedBundleFile {
    /// Normalized forward-slash relative path inside both staged bundle directories.
    pub path: String,
    /// Lowercase 64-character SHA-256 digest in `before_dir`.
    pub before_sha256: String,
    /// Lowercase 64-character SHA-256 digest in `after_dir`.
    pub after_sha256: String,
    /// File byte length in `before_dir`.
    pub before_size_bytes: u64,
    /// File byte length in `after_dir`.
    pub after_size_bytes: u64,
    /// Signed byte delta (`after_size_bytes - before_size_bytes`, saturated to `i64`).
    pub byte_delta: i64,
}

/// Deterministic comparison report between two staged bundle directories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleDiffReport {
    /// Baseline staged bundle directory path.
    pub before_dir: String,
    /// Target staged bundle directory path.
    pub after_dir: String,
    /// Sorted list of files present only in `after_dir`.
    pub added: Vec<BundleFileSummary>,
    /// Sorted list of files present only in `before_dir`.
    pub removed: Vec<BundleFileSummary>,
    /// Sorted list of files present in both directories whose bytes changed.
    pub modified: Vec<ModifiedBundleFile>,
    /// Count of files present in both directories with identical SHA-256 digests.
    pub unchanged_count: usize,
    /// `true` iff `added`, `removed`, and `modified` are all empty.
    pub identical: bool,
}

/// Compares two staged bundle directories (`before_dir` and `after_dir`) deterministically.
///
/// Every regular file in each directory is enumerated in sorted forward-slash relative
/// path order (rejecting symlinks and unsafe paths) and hashed via SHA-256.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] if either path is not an existing directory or
/// contains unsafe paths/symlinks, or [`ERR_PACK_IO`] on filesystem read failures.
pub fn diff_staged_bundles(
    before_dir: &Path,
    after_dir: &Path,
) -> Result<BundleDiffReport, PackError> {
    let before_map = hash_directory_files(before_dir, "before_dir")?;
    let after_map = hash_directory_files(after_dir, "after_dir")?;

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut unchanged_count = 0_usize;

    for (path, before_entry) in &before_map {
        match after_map.get(path) {
            None => removed.push(before_entry.clone()),
            Some(after_entry) => {
                if ct_eq_bytes(
                    before_entry.sha256.as_bytes(),
                    after_entry.sha256.as_bytes(),
                ) {
                    unchanged_count += 1;
                } else {
                    let delta =
                        compute_signed_delta(before_entry.size_bytes, after_entry.size_bytes);
                    modified.push(ModifiedBundleFile {
                        path: path.clone(),
                        before_sha256: before_entry.sha256.clone(),
                        after_sha256: after_entry.sha256.clone(),
                        before_size_bytes: before_entry.size_bytes,
                        after_size_bytes: after_entry.size_bytes,
                        byte_delta: delta,
                    });
                }
            }
        }
    }

    for (path, after_entry) in &after_map {
        if !before_map.contains_key(path) {
            added.push(after_entry.clone());
        }
    }

    let identical = added.is_empty() && removed.is_empty() && modified.is_empty();

    Ok(BundleDiffReport {
        before_dir: before_dir.display().to_string(),
        after_dir: after_dir.display().to_string(),
        added,
        removed,
        modified,
        unchanged_count,
        identical,
    })
}

/// Renders a [`BundleDiffReport`] into deterministic human-readable multi-line text.
pub fn format_bundle_diff_human(report: &BundleDiffReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Bundle diff: {} -> {}",
        report.before_dir, report.after_dir
    );
    let _ = writeln!(
        out,
        "Summary: +{} added, -{} removed, ~{} modified, ={} unchanged (identical: {})",
        report.added.len(),
        report.removed.len(),
        report.modified.len(),
        report.unchanged_count,
        report.identical,
    );

    for item in &report.added {
        let _ = writeln!(
            out,
            "  + {} ({} bytes, sha256:{})",
            item.path, item.size_bytes, item.sha256
        );
    }
    for item in &report.removed {
        let _ = writeln!(
            out,
            "  - {} ({} bytes, sha256:{})",
            item.path, item.size_bytes, item.sha256
        );
    }
    for item in &report.modified {
        let _ = writeln!(
            out,
            "  ~ {} ({:+} bytes, {} -> {})",
            item.path, item.byte_delta, item.before_sha256, item.after_sha256
        );
    }

    out
}

/// Serializes a [`BundleDiffReport`] into canonical pretty-printed, LF-terminated JSON.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] if JSON serialization fails.
pub fn format_bundle_diff_json(report: &BundleDiffReport) -> Result<String, PackError> {
    let mut json = serde_json::to_string_pretty(report).map_err(|err| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "failed to serialize bundle diff report to JSON",
        )
        .with_source(err)
    })?;
    json.push('\n');
    Ok(json)
}

fn hash_directory_files(
    dir: &Path,
    label: &str,
) -> Result<BTreeMap<String, BundleFileSummary>, PackError> {
    if !dir.is_dir() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "bundle diff `{label}` does not exist or is not a directory: {}",
                dir.display()
            ),
        ));
    }

    let mut collected = Vec::new();
    collect_files_recursive(dir, dir, &mut collected)?;
    collected.sort_by(|a, b| a.0.cmp(&b.0));

    let mut map = BTreeMap::new();
    for (rel_path, full_path) in collected {
        let bytes = fs::read(&full_path).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to read staged file `{}`", full_path.display()),
            )
            .with_source(err)
        })?;
        let size_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let sha256 = sha256_hex(&bytes);
        map.insert(
            rel_path.clone(),
            BundleFileSummary {
                path: rel_path,
                size_bytes,
                sha256,
            },
        );
    }

    Ok(map)
}

fn compute_signed_delta(before: u64, after: u64) -> i64 {
    let diff = i128::from(after) - i128::from(before);
    i64::try_from(diff).unwrap_or(if diff.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    })
}
