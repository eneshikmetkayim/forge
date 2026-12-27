//! Fast structured workspace overview (`forge info [--path <dir>] [--json]`).
//!
//! Reads workspace metadata and `[workspace]` members directly from the root
//! `Cargo.toml` without spawning any external subprocesses, grouping crates by
//! FORGE architectural layer (`crates/`, `platforms/`, `runtime/`,
//! `frameworks/`, `desktop/`, `tools/`, `benchmarks/`, `tests/`, `examples/`)
//! and reporting all available CLI subcommands.

use core::fmt::Write as _;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use forge_foundation::{ForgeError, Result, WorkspaceInfo};
use serde::{Deserialize, Serialize};

use crate::audit::resolve_workspace_dir;
use crate::cli::{ALL_SUBCOMMANDS, InfoCliOptions};

/// Canonical architectural layer directories tracked by `forge info`.
pub const CANONICAL_LAYERS: [&str; 9] = [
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

/// Crate count and member names for a single workspace architectural layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerCrateSummary {
    /// Top-level workspace layer directory name (for example `"crates"` or `"runtime"`).
    pub layer: String,
    /// Number of workspace crates belonging to this layer.
    pub crate_count: usize,
    /// Sorted list of workspace member directory/crate names in this layer.
    pub crates: Vec<String>,
}

/// Structured machine-readable output of `forge info [--path <dir>] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfoReport {
    /// Project codename (`"FORGE"`).
    pub codename: String,
    /// Resolved workspace root directory.
    pub workspace_root: String,
    /// Workspace version read from `[workspace.package]` (or compiled fallback).
    pub workspace_version: String,
    /// Workspace SPDX license expression (`"PolyForm-Noncommercial-1.0.0"`).
    pub license: String,
    /// Reference behavioral runtime (`".NET 10 LTS"`).
    pub reference_runtime: String,
    /// Normative specification (`"ECMA-335 6th Edition"`).
    pub normative_spec: String,
    /// Primary supported platform target triple.
    pub primary_target: String,
    /// Total number of workspace member crates discovered.
    pub total_crates: usize,
    /// Ordered per-layer crate counts and member names.
    pub layers: Vec<LayerCrateSummary>,
    /// Map from layer name to crate count for fast scripted lookups.
    pub layer_counts: BTreeMap<String, usize>,
    /// All available `forge` CLI subcommands.
    pub subcommands: Vec<String>,
}

/// Runs `forge info` according to `options` and returns an [`InfoReport`].
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if the requested directory does not
/// exist, is not a directory, or has no readable `Cargo.toml`.
pub fn run_info(options: &InfoCliOptions) -> Result<InfoReport> {
    let root = resolve_workspace_dir(options.path.as_deref())?;
    collect_workspace_info(&root)
}

/// Inspects `workspace_root/Cargo.toml` and builds a structured [`InfoReport`].
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if `Cargo.toml` cannot be read.
pub fn collect_workspace_info(workspace_root: &Path) -> Result<InfoReport> {
    let manifest_path = workspace_root.join("Cargo.toml");
    let manifest_text = fs::read_to_string(&manifest_path).map_err(|err| {
        ForgeError::tooling(795, "failed to read workspace Cargo.toml for `forge info`")
            .with_context(manifest_path.display().to_string())
            .with_source(err)
    })?;

    let defaults = WorkspaceInfo::current();
    let parsed = parse_workspace_manifest(&manifest_text);

    let workspace_version = parsed
        .version
        .unwrap_or_else(|| defaults.workspace_version().to_owned());
    let license = parsed
        .license
        .unwrap_or_else(|| defaults.license().to_owned());

    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for member in &parsed.members {
        let normalized = member.replace('\\', "/");
        let trimmed = normalized.trim_matches('/');
        let (layer, crate_name) = match trimmed.split_once('/') {
            Some((l, rest)) => (l.to_owned(), rest.to_owned()),
            None => (String::from("root"), trimmed.to_owned()),
        };
        grouped.entry(layer).or_default().push(crate_name);
    }

    let mut layers = Vec::new();
    let mut layer_counts = BTreeMap::new();
    let mut total_crates = 0_usize;

    for canonical in CANONICAL_LAYERS {
        let mut crates = grouped.remove(canonical).unwrap_or_default();
        crates.sort();
        let count = crates.len();
        total_crates += count;
        layer_counts.insert(canonical.to_owned(), count);
        layers.push(LayerCrateSummary {
            layer: canonical.to_owned(),
            crate_count: count,
            crates,
        });
    }

    for (extra_layer, mut crates) in grouped {
        crates.sort();
        let count = crates.len();
        total_crates += count;
        layer_counts.insert(extra_layer.clone(), count);
        layers.push(LayerCrateSummary {
            layer: extra_layer,
            crate_count: count,
            crates,
        });
    }

    Ok(InfoReport {
        codename: defaults.codename().to_owned(),
        workspace_root: workspace_root.display().to_string(),
        workspace_version,
        license,
        reference_runtime: defaults.reference_runtime().to_owned(),
        normative_spec: defaults.normative_spec().to_owned(),
        primary_target: defaults.primary_target().to_string(),
        total_crates,
        layers,
        layer_counts,
        subcommands: ALL_SUBCOMMANDS.iter().map(|s| (*s).to_owned()).collect(),
    })
}

struct ParsedWorkspaceManifest {
    version: Option<String>,
    license: Option<String>,
    members: Vec<String>,
}

fn parse_workspace_manifest(content: &str) -> ParsedWorkspaceManifest {
    let mut version = None;
    let mut license = None;
    let mut members = Vec::new();

    let mut section = String::new();
    let mut in_members_array = false;

    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if in_members_array {
            extract_quoted_strings(line, &mut members);
            if line.contains(']') {
                in_members_array = false;
            }
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            line.clone_into(&mut section);
            continue;
        }

        match section.as_str() {
            "[workspace]" => {
                if let Some((key, rhs)) = line.split_once('=')
                    && key.trim() == "members"
                {
                    let rhs = rhs.trim();
                    if let Some(after_bracket) = rhs.strip_prefix('[') {
                        extract_quoted_strings(after_bracket, &mut members);
                        if !after_bracket.contains(']') {
                            in_members_array = true;
                        }
                    }
                }
            }
            "[workspace.package]" => {
                if let Some((key, rhs)) = line.split_once('=') {
                    let key = key.trim();
                    let val = unquote_toml_string(rhs.trim());
                    if key == "version" && !val.is_empty() {
                        version = Some(val);
                    } else if key == "license" && !val.is_empty() {
                        license = Some(val);
                    }
                }
            }
            _ => {}
        }
    }

    ParsedWorkspaceManifest {
        version,
        license,
        members,
    }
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

fn unquote_toml_string(raw: &str) -> String {
    raw.trim().trim_matches('"').trim_matches('\'').to_owned()
}

fn extract_quoted_strings(slice: &str, out: &mut Vec<String>) {
    let mut rest = slice;
    while let Some(start) = rest.find('"') {
        let after_start = &rest[start + 1..];
        let Some(end) = after_start.find('"') else {
            break;
        };
        let item = &after_start[..end];
        if !item.is_empty() {
            out.push(item.to_owned());
        }
        rest = &after_start[end + 1..];
    }
}

/// Formats an [`InfoReport`] for human-readable terminal output.
pub fn format_info_text(report: &InfoReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Workspace Info ===");
    let _ = writeln!(
        out,
        "{:<22} {} v{}",
        "Project:", report.codename, report.workspace_version
    );
    let _ = writeln!(out, "{:<22} {}", "License:", report.license);
    let _ = writeln!(
        out,
        "{:<22} {} ({})",
        "Reference Runtime:", report.reference_runtime, report.normative_spec
    );
    let _ = writeln!(out, "{:<22} {}", "Primary Target:", report.primary_target);
    let _ = writeln!(out, "{:<22} {}", "Workspace Root:", report.workspace_root);
    let _ = writeln!(out, "{:<22} {}", "Total Crates:", report.total_crates);

    let _ = writeln!(out, "\nCrates by Layer:");
    for layer in &report.layers {
        let _ = writeln!(
            out,
            "  {:<14} {:>2} crate(s)",
            format!("{}/", layer.layer),
            layer.crate_count
        );
    }

    let _ = writeln!(
        out,
        "\nCLI Subcommands ({}): {}",
        report.subcommands.len(),
        report.subcommands.join(", ")
    );
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn collects_real_forge_workspace_info_and_layer_counts() -> Result<()> {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| ForgeError::tooling(796, "missing workspace root"))?;

        let report = collect_workspace_info(root)?;
        assert_eq!(report.codename, "FORGE");
        assert_eq!(report.license, "PolyForm-Noncommercial-1.0.0");
        assert!(report.total_crates >= 40);
        assert_eq!(report.subcommands.len(), 13);
        for layer in CANONICAL_LAYERS {
            assert!(
                report.layer_counts.contains_key(layer),
                "missing layer '{layer}'"
            );
        }
        assert!(report.layer_counts["crates"] >= 6);
        assert!(report.layer_counts["runtime"] >= 13);
        assert!(report.layer_counts["tools"] >= 4);

        let text = format_info_text(&report);
        assert!(text.contains("FORGE Workspace Info"));
        assert!(text.contains("PolyForm-Noncommercial-1.0.0"));
        assert!(text.contains("CLI Subcommands (13):"));
        Ok(())
    }
}
