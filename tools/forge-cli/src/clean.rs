//! Path-contained artifact cleaner (`forge clean`).
//!
//! Removes ONLY known FORGE output directories (`dist`, `staging`, `.forge-cache`, and
//! `target` unless `--staged-only` is set) strictly verified to be canonical descendants
//! of the target root directory, rejecting symlinks, NTFS directory junctions, and any
//! paths escaping `--dir`.

use core::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::cli::CleanCliOptions;

/// Known staged/cache output directory names cleaned even under `--staged-only`.
pub const STAGED_OUTPUT_DIRS: [&str; 3] = ["dist", "staging", ".forge-cache"];

/// All known FORGE build and staging output directory names cleaned by default.
pub const ALL_OUTPUT_DIRS: [&str; 4] = ["dist", "staging", ".forge-cache", "target"];

/// Detailed report for a single matched FORGE output directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanedEntry {
    /// Directory name relative to `--dir` (e.g. `"dist"`, `"staging"`, `".forge-cache"`, `"target"`).
    pub name: String,
    /// Canonical filesystem path of the output directory.
    pub path: String,
    /// Total bytes contained in this output directory.
    pub bytes: u64,
    /// Number of files contained in this output directory.
    pub file_count: usize,
    /// `true` if the directory was actually deleted; `false` under `--dry-run`.
    pub removed: bool,
}

/// Structured machine-readable output of `forge clean [--dir <path>] [--staged-only] [--dry-run] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanReport {
    /// Whether `--dry-run` prevented any filesystem deletions.
    pub dry_run: bool,
    /// Whether `--staged-only` excluded `target` from cleanup.
    pub staged_only: bool,
    /// Canonical root directory that was cleaned.
    pub root_dir: String,
    /// Canonical paths matched for cleanup (populated in both `--dry-run` and real runs).
    pub planned_paths: Vec<String>,
    /// Canonical paths actually deleted from disk (empty under `--dry-run`).
    pub removed_paths: Vec<String>,
    /// Per-directory breakdown of matched output directories and sizes.
    pub entries: Vec<CleanedEntry>,
    /// Total bytes reclaimed (or that would be reclaimed under `--dry-run`).
    pub reclaimed_bytes: u64,
    /// Total files removed (or that would be removed under `--dry-run`).
    pub files_removed: usize,
}

/// Strictly verifies that `candidate` is a real directory (not a symlink or NTFS junction)
/// whose canonical path is a strict descendant of `canonical_root`.
///
/// # Errors
///
/// Returns a structured [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if
/// `candidate` is a symlink/junction, not a directory, or canonicalizes outside
/// `canonical_root`.
pub fn verify_contained_dir(canonical_root: &Path, candidate: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(candidate).map_err(|err| {
        ForgeError::tooling(780, "failed to inspect candidate directory metadata")
            .with_context(candidate.display().to_string())
            .with_source(err)
    })?;

    if meta.file_type().is_symlink() || fs::read_link(candidate).is_ok() {
        return Err(
            ForgeError::tooling(781, "refusing to clean symlink or directory junction")
                .with_context(candidate.display().to_string()),
        );
    }

    if !meta.is_dir() {
        return Err(
            ForgeError::tooling(782, "refusing to clean non-directory output entry")
                .with_context(candidate.display().to_string()),
        );
    }

    let canonical_candidate = fs::canonicalize(candidate).map_err(|err| {
        ForgeError::tooling(783, "failed to canonicalize candidate output directory")
            .with_context(candidate.display().to_string())
            .with_source(err)
    })?;

    if !canonical_candidate.starts_with(canonical_root) || canonical_candidate == canonical_root {
        return Err(ForgeError::tooling(
            784,
            "refusing to clean path escaping target root directory",
        )
        .with_context(format!(
            "root={}, candidate={}",
            canonical_root.display(),
            canonical_candidate.display()
        )));
    }

    Ok(canonical_candidate)
}

/// Executes `forge clean` according to `options` and returns a [`CleanReport`].
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if `--dir` does not exist or is not a directory,
/// if any matched output directory is a symlink/junction or escapes `--dir`, or if
/// filesystem removal fails.
pub fn run_clean(options: &CleanCliOptions) -> Result<CleanReport> {
    let root_input = options.dir.clone().unwrap_or_else(|| PathBuf::from("."));
    if !root_input.exists() {
        return Err(
            ForgeError::tooling(785, "clean target directory does not exist")
                .with_context(root_input.display().to_string()),
        );
    }
    if !root_input.is_dir() {
        return Err(
            ForgeError::tooling(786, "clean target path must be a directory")
                .with_context(root_input.display().to_string()),
        );
    }

    let canonical_root = fs::canonicalize(&root_input).map_err(|err| {
        ForgeError::tooling(787, "failed to canonicalize clean target directory")
            .with_context(root_input.display().to_string())
            .with_source(err)
    })?;

    let candidates: &[&str] = if options.staged_only {
        &STAGED_OUTPUT_DIRS
    } else {
        &ALL_OUTPUT_DIRS
    };

    // Pass 1: validate EVERY candidate and measure sizes BEFORE deleting anything (fail-closed).
    let mut verified: Vec<(&str, PathBuf, u64, usize)> = Vec::new();
    for &dir_name in candidates {
        let candidate = canonical_root.join(dir_name);
        if fs::symlink_metadata(&candidate).is_err() {
            continue;
        }
        let canonical_candidate = verify_contained_dir(&canonical_root, &candidate)?;
        let (bytes, file_count) = measure_and_verify_tree(&canonical_root, &canonical_candidate)?;
        verified.push((dir_name, canonical_candidate, bytes, file_count));
    }

    // Pass 2: remove verified directories unless `--dry-run`.
    let mut entries = Vec::with_capacity(verified.len());
    let mut planned_paths = Vec::with_capacity(verified.len());
    let mut removed_paths = Vec::new();
    let mut reclaimed_bytes = 0_u64;
    let mut files_removed = 0_usize;

    for (dir_name, canonical_path, bytes, file_count) in verified {
        let display_path = normalize_clean_display_path(&canonical_path);
        let removed = if options.dry_run {
            false
        } else {
            fs::remove_dir_all(&canonical_path).map_err(|err| {
                ForgeError::tooling(788, "failed to remove output directory")
                    .with_context(canonical_path.display().to_string())
                    .with_source(err)
            })?;
            removed_paths.push(display_path.clone());
            true
        };

        planned_paths.push(display_path.clone());
        reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
        files_removed = files_removed.saturating_add(file_count);
        entries.push(CleanedEntry {
            name: dir_name.to_owned(),
            path: display_path,
            bytes,
            file_count,
            removed,
        });
    }

    Ok(CleanReport {
        dry_run: options.dry_run,
        staged_only: options.staged_only,
        root_dir: normalize_clean_display_path(&canonical_root),
        planned_paths,
        removed_paths,
        entries,
        reclaimed_bytes,
        files_removed,
    })
}

fn measure_and_verify_tree(canonical_root: &Path, dir: &Path) -> Result<(u64, usize)> {
    let mut stack = vec![dir.to_path_buf()];
    let mut total_bytes = 0_u64;
    let mut file_count = 0_usize;

    while let Some(current) = stack.pop() {
        let read_dir = fs::read_dir(&current).map_err(|err| {
            ForgeError::tooling(789, "failed to traverse output directory during clean")
                .with_context(current.display().to_string())
                .with_source(err)
        })?;

        for entry_res in read_dir {
            let entry = entry_res.map_err(|err| {
                ForgeError::tooling(789, "failed to read directory entry during clean")
                    .with_context(current.display().to_string())
                    .with_source(err)
            })?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|err| {
                ForgeError::tooling(789, "failed to inspect entry metadata during clean")
                    .with_context(path.display().to_string())
                    .with_source(err)
            })?;

            if meta.file_type().is_symlink() || fs::read_link(&path).is_ok() {
                return Err(ForgeError::tooling(
                    781,
                    "refusing to clean directory containing symlink or junction",
                )
                .with_context(path.display().to_string()));
            }

            if meta.is_dir() {
                let canonical_sub = fs::canonicalize(&path).map_err(|err| {
                    ForgeError::tooling(783, "failed to canonicalize nested output directory")
                        .with_context(path.display().to_string())
                        .with_source(err)
                })?;
                if !canonical_sub.starts_with(canonical_root) {
                    return Err(ForgeError::tooling(
                        784,
                        "refusing to clean nested path escaping target root directory",
                    )
                    .with_context(canonical_sub.display().to_string()));
                }
                stack.push(canonical_sub);
            } else {
                total_bytes = total_bytes.saturating_add(meta.len());
                file_count = file_count.saturating_add(1);
            }
        }
    }

    Ok((total_bytes, file_count))
}

fn normalize_clean_display_path(path: &Path) -> String {
    let raw = path.display().to_string();
    raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_owned()
}

/// Formats a [`CleanReport`] for human-readable terminal output.
pub fn format_clean_text(report: &CleanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Clean ===");
    let _ = writeln!(
        out,
        "{:<18} {}",
        "Mode:",
        if report.dry_run {
            "DRY-RUN (no files removed)"
        } else {
            "CLEANED"
        }
    );
    let _ = writeln!(out, "{:<18} {}", "Root Directory:", report.root_dir);
    let _ = writeln!(
        out,
        "{:<18} {}",
        "Scope:",
        if report.staged_only {
            "staged-only (dist, staging, .forge-cache)"
        } else {
            "all (dist, staging, .forge-cache, target)"
        }
    );
    let _ = writeln!(
        out,
        "{:<18} {} bytes across {} file(s)",
        if report.dry_run {
            "Reclaimable:"
        } else {
            "Reclaimed:"
        },
        report.reclaimed_bytes,
        report.files_removed
    );

    if report.entries.is_empty() {
        let _ = writeln!(out, "No known FORGE output directories found.");
    } else {
        let _ = writeln!(out, "Directories:");
        for entry in &report.entries {
            let tag = if entry.removed { "REMOVED" } else { "PLANNED" };
            let _ = writeln!(
                out,
                "  [{tag}] {:<14} {} ({} bytes, {} file(s))",
                entry.name, entry.path, entry.bytes, entry.file_count
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static CLEAN_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_clean_dir(tag: &str) -> Result<PathBuf> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let id = CLEAN_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forge_clean_unit_{tag}_{}_{nanos}_{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|err| {
            ForgeError::tooling(789, "failed to create temp clean dir").with_source(err)
        })?;
        Ok(dir)
    }

    #[test]
    fn clean_dry_run_staged_only_and_real_cleanup_work_and_preserve_sources() -> Result<()> {
        let dir = temp_clean_dir("basic")?;
        fs::create_dir_all(dir.join("dist"))
            .map_err(|e| ForgeError::tooling(789, "mkdir dist").with_source(e))?;
        fs::create_dir_all(dir.join("staging"))
            .map_err(|e| ForgeError::tooling(789, "mkdir staging").with_source(e))?;
        fs::create_dir_all(dir.join(".forge-cache"))
            .map_err(|e| ForgeError::tooling(789, "mkdir cache").with_source(e))?;
        fs::create_dir_all(dir.join("target"))
            .map_err(|e| ForgeError::tooling(789, "mkdir target").with_source(e))?;
        fs::create_dir_all(dir.join("src"))
            .map_err(|e| ForgeError::tooling(789, "mkdir src").with_source(e))?;

        fs::write(dir.join("dist").join("app.zip"), vec![1_u8; 100])
            .map_err(|e| ForgeError::tooling(789, "write dist").with_source(e))?;
        fs::write(dir.join("staging").join("meta.txt"), vec![2_u8; 50])
            .map_err(|e| ForgeError::tooling(789, "write staging").with_source(e))?;
        fs::write(dir.join(".forge-cache").join("idx.bin"), vec![3_u8; 25])
            .map_err(|e| ForgeError::tooling(789, "write cache").with_source(e))?;
        fs::write(dir.join("target").join("debug.bin"), vec![4_u8; 200])
            .map_err(|e| ForgeError::tooling(789, "write target").with_source(e))?;
        fs::write(dir.join("src").join("main.rs"), "fn main() {}\n")
            .map_err(|e| ForgeError::tooling(789, "write src").with_source(e))?;

        // 1. Dry-run does not remove anything.
        let dry = run_clean(&CleanCliOptions {
            dir: Some(dir.clone()),
            staged_only: false,
            dry_run: true,
            json: false,
        })?;
        assert!(dry.dry_run);
        assert_eq!(dry.removed_paths.len(), 0);
        assert_eq!(dry.planned_paths.len(), 4);
        assert_eq!(dry.reclaimed_bytes, 375);
        assert_eq!(dry.files_removed, 4);
        assert!(dir.join("dist").is_dir());
        assert!(dir.join("target").is_dir());

        // 2. Staged-only removes dist, staging, .forge-cache and leaves target & src intact.
        let staged = run_clean(&CleanCliOptions {
            dir: Some(dir.clone()),
            staged_only: true,
            dry_run: false,
            json: false,
        })?;
        assert!(!staged.dry_run);
        assert!(staged.staged_only);
        assert_eq!(staged.removed_paths.len(), 3);
        assert_eq!(staged.reclaimed_bytes, 175);
        assert!(!dir.join("dist").exists());
        assert!(!dir.join("staging").exists());
        assert!(!dir.join(".forge-cache").exists());
        assert!(dir.join("target").is_dir());
        assert!(dir.join("src").join("main.rs").is_file());

        // 3. Full clean removes remaining target and leaves src intact.
        let full = run_clean(&CleanCliOptions {
            dir: Some(dir.clone()),
            staged_only: false,
            dry_run: false,
            json: false,
        })?;
        assert_eq!(full.removed_paths.len(), 1);
        assert_eq!(full.reclaimed_bytes, 200);
        assert!(!dir.join("target").exists());
        assert!(dir.join("src").join("main.rs").is_file());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn containment_guard_rejects_outside_and_root_paths() -> Result<()> {
        let root = temp_clean_dir("root")?;
        let outside = temp_clean_dir("outside")?;
        let canonical_root = fs::canonicalize(&root)
            .map_err(|e| ForgeError::tooling(789, "canon root").with_source(e))?;

        assert!(verify_contained_dir(&canonical_root, &root).is_err());
        assert!(verify_contained_dir(&canonical_root, &outside).is_err());

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
        Ok(())
    }
}
