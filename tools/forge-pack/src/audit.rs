//! Programmatic workspace `unsafe` code security auditor for **FORGE**.
//!
//! Scans every `.rs` source file across the FORGE workspace using a comment- and
//! string-literal-aware Rust tokenizer to verify:
//! 1. Every crate declaring `#![forbid(unsafe_code)]` contains zero `unsafe` tokens.
//! 2. No crate outside [`APPROVED_UNSAFE_CRATES`] contains any `unsafe` keyword in
//!    non-test `src/` code.
//! 3. Every `unsafe` site in non-test `src/` code has a documented `// SAFETY:` or
//!    `# Safety` invariant comment immediately preceding it.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::{ERR_PACK_AUDIT_VIOLATION, ERR_PACK_IO};

/// Workspace crates explicitly permitted to contain audited `unsafe` FFI/JIT boundaries.
pub const APPROVED_UNSAFE_CRATES: &[&str] = &[
    "crates/forge-interop",
    "platforms/forge-win32",
    "runtime/forge-jit",
];

const WORKSPACE_ROOT_DIRS: &[&str] = &[
    "crates",
    "platforms",
    "runtime",
    "frameworks",
    "desktop",
    "tools",
    "benchmarks",
    "tests",
    "examples",
];

/// Structural classification of an audited `unsafe` site in Rust source code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsafeSiteKind {
    /// `unsafe { ... }` expression block.
    UnsafeBlock,
    /// `unsafe fn ...` function declaration.
    UnsafeFn,
    /// `unsafe extern ...` foreign block declaration.
    UnsafeExtern,
    /// `unsafe impl ...` trait implementation.
    UnsafeImpl,
    /// `#[unsafe(no_mangle)]` or similar Rust 2024 unsafe attribute.
    UnsafeAttr,
    /// `unsafe extern "..." fn(...)` function pointer type annotation or other token.
    UnsafeTypeOrOther,
}

/// Single audited `unsafe` occurrence found in non-test `src/` code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsafeSite {
    /// Owning crate path relative to workspace root (e.g. `platforms/forge-win32`).
    pub crate_path: String,
    /// File path relative to workspace root with forward slashes.
    pub file_path: String,
    /// 1-based line number of the `unsafe` keyword.
    pub line: usize,
    /// Classification of the `unsafe` construct.
    pub kind: UnsafeSiteKind,
    /// Trimmed source line snippet.
    pub snippet: String,
    /// Whether a `// SAFETY:` or `# Safety` justification appears within 12 lines above.
    pub has_safety_comment: bool,
}

/// Per-crate `unsafe` boundary verification status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrateUnsafeStatus {
    /// Crate path relative to workspace root (e.g. `crates/forge-foundation`).
    pub crate_path: String,
    /// Whether the crate root (`src/lib.rs` or `src/main.rs`) declares `#![forbid(unsafe_code)]`.
    pub forbids_unsafe_code: bool,
    /// Whether the crate is listed in [`APPROVED_UNSAFE_CRATES`].
    pub in_allowlist: bool,
    /// Count of non-test `src/` `unsafe` sites (excluding `UnsafeTypeOrOther` type annotations).
    pub src_unsafe_sites: usize,
    /// Count of `unsafe` sites in `#[cfg(test)]` or `tests/` code.
    pub test_unsafe_sites: usize,
}

/// Complete programmatic `unsafe` audit report for the FORGE workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceUnsafeAudit {
    /// Total workspace member crates discovered.
    pub total_crates: usize,
    /// Number of crates declaring `#![forbid(unsafe_code)]`.
    pub forbid_unsafe_crates: usize,
    /// Total `.rs` files scanned across the workspace.
    pub total_rs_files: usize,
    /// Per-crate summary sorted by crate path.
    pub crates: Vec<CrateUnsafeStatus>,
    /// All non-test `src/` `unsafe` sites found across the workspace.
    pub src_unsafe_sites: Vec<UnsafeSite>,
    /// Policy violations discovered (empty iff audit passed cleanly).
    pub violations: Vec<String>,
}

impl WorkspaceUnsafeAudit {
    /// Returns `Ok(())` if zero policy violations were found, or [`ERR_PACK_AUDIT_VIOLATION`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_PACK_AUDIT_VIOLATION`] summarizing every violation.
    pub fn assert_clean(&self) -> Result<()> {
        if self.violations.is_empty() {
            Ok(())
        } else {
            Err(ForgeError::new(
                ERR_PACK_AUDIT_VIOLATION,
                format!(
                    "workspace unsafe audit failed with {} violation(s): {}",
                    self.violations.len(),
                    self.violations.join("; ")
                ),
            ))
        }
    }
}

/// Scans the FORGE workspace at `workspace_root` and verifies all `unsafe` boundary rules.
///
/// # Errors
///
/// Returns [`ERR_PACK_IO`] if workspace directories or `.rs` files cannot be read.
pub fn audit_workspace(workspace_root: &Path) -> Result<WorkspaceUnsafeAudit> {
    let crate_dirs = discover_workspace_crates(workspace_root)?;

    let mut crate_map: BTreeMap<String, CrateUnsafeStatus> = BTreeMap::new();
    let mut all_src_sites = Vec::new();
    let mut violations = Vec::new();
    let mut total_rs_files = 0_usize;

    for (crate_rel, crate_dir) in &crate_dirs {
        let (status, rs_count) = audit_single_crate(
            workspace_root,
            crate_rel,
            crate_dir,
            &mut all_src_sites,
            &mut violations,
        )?;
        total_rs_files += rs_count;
        crate_map.insert(crate_rel.clone(), status);
    }

    let crates: Vec<CrateUnsafeStatus> = crate_map.into_values().collect();
    let forbid_unsafe_crates = crates.iter().filter(|c| c.forbids_unsafe_code).count();

    Ok(WorkspaceUnsafeAudit {
        total_crates: crates.len(),
        forbid_unsafe_crates,
        total_rs_files,
        crates,
        src_unsafe_sites: all_src_sites,
        violations,
    })
}

fn discover_workspace_crates(workspace_root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut crate_dirs = Vec::new();
    for root_name in WORKSPACE_ROOT_DIRS {
        let dir = workspace_root.join(root_name);
        if !dir.is_dir() {
            continue;
        }
        let read_dir = fs::read_dir(&dir).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to read workspace layer `{}`", dir.display()),
            )
            .with_source(err)
        })?;
        for entry_res in read_dir {
            let entry = entry_res.map_err(|err| {
                ForgeError::new(
                    ERR_PACK_IO,
                    format!("failed to read entry in `{}`", dir.display()),
                )
                .with_source(err)
            })?;
            let path = entry.path();
            if path.is_dir() && path.join("Cargo.toml").is_file() {
                let rel = normalize_rel_path(workspace_root, &path)?;
                crate_dirs.push((rel, path));
            }
        }
    }
    crate_dirs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(crate_dirs)
}

fn audit_single_crate(
    workspace_root: &Path,
    crate_rel: &str,
    crate_dir: &Path,
    all_src_sites: &mut Vec<UnsafeSite>,
    violations: &mut Vec<String>,
) -> Result<(CrateUnsafeStatus, usize)> {
    let forbids = check_crate_forbids_unsafe(crate_dir)?;
    let in_allowlist = APPROVED_UNSAFE_CRATES.contains(&crate_rel);

    let mut rs_files = Vec::new();
    collect_rs_files(crate_dir, &mut rs_files)?;
    rs_files.sort();
    let rs_count = rs_files.len();

    let mut src_count = 0_usize;
    let mut test_count = 0_usize;

    for rs_path in rs_files {
        let file_rel = normalize_rel_path(workspace_root, &rs_path)?;
        let source = fs::read_to_string(&rs_path).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to read Rust source `{}`", rs_path.display()),
            )
            .with_source(err)
        })?;

        let is_src_file = file_rel
            .strip_prefix(crate_rel)
            .is_some_and(|sub| sub.starts_with("/src/"));
        let test_start_line = find_cfg_test_start_line(&source);
        let raw_lines: Vec<&str> = source.lines().collect();

        for (line_num, col_offset) in scan_unsafe_tokens(&source) {
            let line_text = raw_lines
                .get(line_num.saturating_sub(1))
                .copied()
                .unwrap_or("");
            let kind = classify_unsafe_site(line_text, col_offset);
            let in_test_region =
                !is_src_file || test_start_line.is_some_and(|start| line_num >= start);

            if in_test_region {
                test_count += 1;
                if forbids {
                    violations.push(format!(
                        "crate `{crate_rel}` declares #![forbid(unsafe_code)] but contains `unsafe` at {file_rel}:{line_num}"
                    ));
                }
                continue;
            }

            if kind != UnsafeSiteKind::UnsafeTypeOrOther {
                src_count += 1;
            }
            let has_safety = has_nearby_safety_comment(&raw_lines, line_num);
            if forbids {
                violations.push(format!(
                    "crate `{crate_rel}` declares #![forbid(unsafe_code)] but contains `unsafe` at {file_rel}:{line_num}"
                ));
            }
            if !in_allowlist {
                violations.push(format!(
                    "unapproved `unsafe` outside allowlist in `{file_rel}:{line_num}`"
                ));
            }
            if kind != UnsafeSiteKind::UnsafeTypeOrOther && !has_safety {
                violations.push(format!(
                    "missing `// SAFETY:` or `# Safety` comment for `unsafe` at `{file_rel}:{line_num}`"
                ));
            }
            if kind != UnsafeSiteKind::UnsafeTypeOrOther {
                all_src_sites.push(UnsafeSite {
                    crate_path: crate_rel.to_owned(),
                    file_path: file_rel.clone(),
                    line: line_num,
                    kind,
                    snippet: line_text.trim().to_owned(),
                    has_safety_comment: has_safety,
                });
            }
        }
    }

    if !forbids && !in_allowlist {
        violations.push(format!(
            "crate `{crate_rel}` is outside APPROVED_UNSAFE_CRATES and must declare #![forbid(unsafe_code)]"
        ));
    }

    Ok((
        CrateUnsafeStatus {
            crate_path: crate_rel.to_owned(),
            forbids_unsafe_code: forbids,
            in_allowlist,
            src_unsafe_sites: src_count,
            test_unsafe_sites: test_count,
        },
        rs_count,
    ))
}

fn check_crate_forbids_unsafe(crate_dir: &Path) -> Result<bool> {
    let mut roots = Vec::new();
    let lib_rs = crate_dir.join("src").join("lib.rs");
    let main_rs = crate_dir.join("src").join("main.rs");
    if lib_rs.is_file() {
        roots.push(lib_rs);
    }
    if main_rs.is_file() {
        roots.push(main_rs);
    }
    if roots.is_empty() {
        return Ok(false);
    }
    for root in roots {
        let content = fs::read_to_string(&root).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to read crate root `{}`", root.display()),
            )
            .with_source(err)
        })?;
        if !content.contains("#![forbid(unsafe_code)]") {
            return Ok(false);
        }
    }
    Ok(true)
}

fn normalize_rel_path(root: &Path, path: &Path) -> Result<String> {
    let rel = path.strip_prefix(root).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to strip workspace root from `{}`", path.display()),
        )
        .with_source(err)
    })?;
    Ok(rel.to_string_lossy().replace('\\', "/"))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let read_dir = fs::read_dir(dir).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to read directory `{}`", dir.display()),
        )
        .with_source(err)
    })?;
    for entry_res in read_dir {
        let entry = entry_res.map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to read directory entry in `{}`", dir.display()),
            )
            .with_source(err)
        })?;
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "target" | "obj" | "bin" | ".git") {
                continue;
            }
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn find_cfg_test_start_line(source: &str) -> Option<usize> {
    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed == "#[cfg(test)]" {
            return Some(idx + 1);
        }
    }
    None
}

fn has_nearby_safety_comment(lines: &[&str], line_num: usize) -> bool {
    let idx = line_num.saturating_sub(1);
    let start = idx.saturating_sub(12);
    for &line in &lines[start..=idx] {
        if line.contains("SAFETY:") || line.contains("# Safety") {
            return true;
        }
    }
    false
}

fn classify_unsafe_site(line: &str, col_offset: usize) -> UnsafeSiteKind {
    let prefix = line.get(..col_offset).unwrap_or("");
    let suffix = line.get(col_offset..).unwrap_or("");
    let trimmed_suffix = suffix.strip_prefix("unsafe").unwrap_or("").trim_start();

    if prefix.trim_end().ends_with("#[") && trimmed_suffix.starts_with('(') {
        return UnsafeSiteKind::UnsafeAttr;
    }
    if trimmed_suffix.starts_with('{') {
        return UnsafeSiteKind::UnsafeBlock;
    }
    if trimmed_suffix.starts_with("fn")
        && trimmed_suffix
            .as_bytes()
            .get(2)
            .is_none_or(|&b| !is_ident_continue(b))
    {
        return UnsafeSiteKind::UnsafeFn;
    }
    if trimmed_suffix.starts_with("impl")
        && trimmed_suffix
            .as_bytes()
            .get(4)
            .is_none_or(|&b| !is_ident_continue(b))
    {
        return UnsafeSiteKind::UnsafeImpl;
    }
    if trimmed_suffix.starts_with("extern") {
        // Distinguish `pub unsafe extern "C" fn ...` vs `unsafe extern "system" {` vs type `let f: unsafe extern "system" fn(...)`
        if trimmed_suffix.contains(" fn") && prefix.contains(':') {
            return UnsafeSiteKind::UnsafeTypeOrOther;
        }
        if trimmed_suffix.contains(" fn") {
            return UnsafeSiteKind::UnsafeFn;
        }
        return UnsafeSiteKind::UnsafeExtern;
    }
    UnsafeSiteKind::UnsafeTypeOrOther
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Scans Rust source code for exact `unsafe` keyword tokens outside comments, string
/// literals, raw string literals, and character literals. Returns `(1-based line, byte col)`.
pub(crate) fn scan_unsafe_tokens(source: &str) -> Vec<(usize, usize)> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0_usize;
    let mut line = 1_usize;
    let mut line_start = 0_usize;
    let mut hits = Vec::new();

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            line_start = i;
            continue;
        }

        // Line comment: // ...
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Nested block comment: /* ... */
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1_usize;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                    line_start = i;
                } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        // Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        if let Some((next_i, added_lines, new_line_start)) =
            try_skip_raw_string(bytes, i, line_start)
        {
            i = next_i;
            line += added_lines;
            line_start = new_line_start;
            continue;
        }

        // Normal string literal: "...", b"...", c"..."
        if b == b'"' || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'"') {
            i += if b == b'"' { 1 } else { 2 };
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        line += 1;
                        line_start = i + 2;
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                    line_start = i + 1;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }

        // Character literal: 'a', '\'', '\x7f', '\u{...}', b'a' (skip lifetimes like 'a)
        if b == b'\'' || (b == b'b' && i + 1 < len && bytes[i + 1] == b'\'') {
            let quote_pos = if b == b'\'' { i } else { i + 1 };
            if let Some(end_pos) = try_skip_char_literal(bytes, quote_pos) {
                i = end_pos;
                continue;
            }
        }

        // Identifier
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            if &bytes[start..i] == b"unsafe" {
                hits.push((line, start.saturating_sub(line_start)));
            }
            continue;
        }

        i += 1;
    }

    hits
}

fn try_skip_raw_string(
    bytes: &[u8],
    start: usize,
    cur_line_start: usize,
) -> Option<(usize, usize, usize)> {
    let len = bytes.len();
    let mut pos = start;
    if matches!(bytes[pos], b'b' | b'c') && pos + 1 < len && bytes[pos + 1] == b'r' {
        pos += 2;
    } else if bytes[pos] == b'r' {
        pos += 1;
    } else {
        return None;
    }

    let mut hashes = 0_usize;
    while pos < len && bytes[pos] == b'#' {
        hashes += 1;
        pos += 1;
    }
    if pos >= len || bytes[pos] != b'"' {
        return None;
    }
    pos += 1;

    let mut added_lines = 0_usize;
    let mut line_start = cur_line_start;
    while pos < len {
        if bytes[pos] == b'\n' {
            added_lines += 1;
            pos += 1;
            line_start = pos;
            continue;
        }
        if bytes[pos] == b'"' {
            let mut matched = 0_usize;
            while matched < hashes && pos + 1 + matched < len && bytes[pos + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                return Some((pos + 1 + hashes, added_lines, line_start));
            }
        }
        pos += 1;
    }
    Some((len, added_lines, line_start))
}

fn try_skip_char_literal(bytes: &[u8], quote_pos: usize) -> Option<usize> {
    let len = bytes.len();
    if quote_pos + 2 >= len {
        return None;
    }
    if bytes[quote_pos + 1] == b'\\' {
        let mut p = quote_pos + 2;
        if p < len {
            p += 1;
        }
        while p < len && bytes[p] != b'\'' && bytes[p] != b'\n' && p - quote_pos <= 12 {
            p += 1;
        }
        if p < len && bytes[p] == b'\'' {
            return Some(p + 1);
        }
        return None;
    }
    // Single UTF-8 scalar followed immediately by `'`
    let rest = core::str::from_utf8(&bytes[quote_pos + 1..]).ok()?;
    let ch = rest.chars().next()?;
    let close_pos = quote_pos + 1 + ch.len_utf8();
    if close_pos < len && bytes[close_pos] == b'\'' {
        Some(close_pos + 1)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanner_ignores_comments_and_strings_but_detects_real_unsafe() {
        let sample = r##"
// unsafe comment
/* outer /* unsafe nested */ comment */
const S: &str = "unsafe block inside string";
const R: &str = r#"unsafe raw string"#;
fn foo<'a>(x: &'a u8) -> u8 {
    // SAFETY: test
    unsafe { *x }
}
"##;
        let hits = scan_unsafe_tokens(sample);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, 8);
    }
}
