//! `forge init` and `forge.toml` project manifest validation & serialization.
//!
//! Provides a pure-safe subset TOML parser and deterministic serializer for `forge.toml`
//! project manifests (`[project]`, `[runtime]`, `[packaging]`), along with strict Windows
//! reserved-device-name and path-traversal project name validation shared across `forge init`
//! and `forge new`.

use core::fmt::Write as _;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::audit::EXPECTED_WORKSPACE_LICENSE;
use crate::cli::InitCliOptions;

/// Default version written to newly initialized `forge.toml` manifests.
pub const DEFAULT_MANIFEST_VERSION: &str = "0.1.0";

/// Windows reserved device base names (case-insensitive) rejected in project names and
/// scaffolded path components.
pub const WINDOWS_RESERVED_DEVICE_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Supported `[project].kind` values in `forge.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ManifestProjectKind {
    /// Minimal `.NET 10.0` C# console application runnable on `ForgeCLR`.
    #[default]
    ManagedConsole,
    /// Rust-native HTTP web service (`forge-web`, `forge-http`).
    NativeWeb,
    /// Rust-native supervised service (`forge-hosting`, `forge-config`, `forge-di`).
    NativeService,
    /// Windows 11 Direct2D/DirectWrite Fluent 2 desktop application (ADR-004).
    DesktopApp,
    /// Rust-native command-line tool built on `forge-foundation`.
    CliTool,
}

impl ManifestProjectKind {
    /// Returns all supported manifest project kinds in canonical order.
    pub const fn all() -> [Self; 5] {
        [
            Self::ManagedConsole,
            Self::NativeWeb,
            Self::NativeService,
            Self::DesktopApp,
            Self::CliTool,
        ]
    }

    /// Parses a `[project].kind` string value.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] if `raw` is not one of the five supported kinds.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "managed-console" => Ok(Self::ManagedConsole),
            "native-web" => Ok(Self::NativeWeb),
            "native-service" => Ok(Self::NativeService),
            "desktop-app" => Ok(Self::DesktopApp),
            "cli-tool" => Ok(Self::CliTool),
            other => Err(ForgeError::tooling(
                761,
                format!("invalid project kind `{other}`"),
            )
            .with_context(
                "valid kinds: managed-console, native-web, native-service, desktop-app, cli-tool",
            )),
        }
    }

    /// Returns the canonical kebab-case identifier for this project kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManagedConsole => "managed-console",
            Self::NativeWeb => "native-web",
            Self::NativeService => "native-service",
            Self::DesktopApp => "desktop-app",
            Self::CliTool => "cli-tool",
        }
    }
}

/// Supported `[runtime].tier` values in `forge.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeTier {
    /// Tier 0 reference CIL interpreter (default).
    #[default]
    Tier0,
    /// Tier 1 baseline custom Windows x64 JIT.
    Tier1,
    /// Tier 2 optimizing custom Windows x64 JIT.
    Tier2,
}

impl RuntimeTier {
    /// Parses a `[runtime].tier` string value.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] if `raw` is not `tier0`, `tier1`, or `tier2`.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "tier0" => Ok(Self::Tier0),
            "tier1" => Ok(Self::Tier1),
            "tier2" => Ok(Self::Tier2),
            other => Err(
                ForgeError::tooling(762, format!("invalid runtime tier `{other}`"))
                    .with_context("valid tiers: tier0, tier1, tier2"),
            ),
        }
    }

    /// Returns the canonical lowercase identifier (`"tier0"`, `"tier1"`, or `"tier2"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier0 => "tier0",
            Self::Tier1 => "tier1",
            Self::Tier2 => "tier2",
        }
    }
}

/// `[project]` section of a `forge.toml` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectManifestSection {
    /// Validated project identifier.
    pub name: String,
    /// Semantic version string (e.g. `"0.1.0"`).
    pub version: String,
    /// Project archetype (`managed-console`, `native-web`, `native-service`, `desktop-app`, `cli-tool`).
    pub kind: ManifestProjectKind,
}

/// `[runtime]` section of a `forge.toml` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeManifestSection {
    /// Target execution tier (`tier0`, `tier1`, `tier2`).
    pub tier: RuntimeTier,
}

/// `[packaging]` section of a `forge.toml` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackagingManifestSection {
    /// SPDX license expression (default `"PolyForm-Noncommercial-1.0.0"`).
    pub license: String,
}

/// Strongly typed representation of a `forge.toml` project manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeManifest {
    /// `[project]` metadata section.
    pub project: ProjectManifestSection,
    /// `[runtime]` execution tier section.
    pub runtime: RuntimeManifestSection,
    /// `[packaging]` distribution and license section.
    pub packaging: PackagingManifestSection,
}

/// Line-numbered validation error produced when parsing a malformed `forge.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestDiagnostic {
    /// 1-based line number in `forge.toml` where the problem occurred.
    pub line: usize,
    /// Human-readable description of the syntax or schema violation.
    pub message: String,
}

/// Structured output of `forge init [--kind <kind>] [--name <name>] [--dir <path>] [--dry-run] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitReport {
    /// Whether `--dry-run` prevented writing to disk.
    pub dry_run: bool,
    /// Whether `forge.toml` was actually written to disk (`!dry_run`).
    pub written: bool,
    /// Target project directory.
    pub project_dir: String,
    /// Full path to the generated or planned `forge.toml`.
    pub manifest_path: String,
    /// Exact UTF-8 byte length of the rendered `forge.toml`.
    pub bytes: usize,
    /// Validated manifest structure.
    pub manifest: ForgeManifest,
    /// Deterministic rendered `forge.toml` contents.
    pub rendered_toml: String,
}

/// Returns `true` if `candidate` matches a reserved Windows DOS device name (`CON`, `PRN`,
/// `AUX`, `NUL`, `COM1..9`, `LPT1..9`) case-insensitively, including with a dot extension
/// such as `CON.txt` or `nul.toml`.
pub fn is_windows_reserved_device_name(candidate: &str) -> bool {
    let trimmed = candidate.trim().trim_end_matches('.');
    let base = trimmed.split('.').next().unwrap_or(trimmed);
    WINDOWS_RESERVED_DEVICE_NAMES
        .iter()
        .any(|reserved| base.eq_ignore_ascii_case(reserved))
}

/// Strictly validates a FORGE project name for both Rust and C# ecosystems on Windows.
///
/// Rejects:
/// - Empty or whitespace-padded strings
/// - Path traversal (`..`), path separators (`/` or `\`), drive colons (`:`), NUL bytes, or dots
/// - Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`, case-insensitively)
/// - Invalid Rust/C# identifiers (must start with an ASCII letter `A-Za-z`, contain only
///   `[A-Za-z0-9_-]`, not end with `-`, and be at most 128 characters)
///
/// # Errors
///
/// Returns a structured [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] describing
/// why the name was rejected.
pub fn validate_project_name(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.trim() != raw {
        return Err(ForgeError::tooling(
            763,
            "project name must not be empty or contain leading/trailing whitespace",
        ));
    }
    if raw.len() > 128 {
        return Err(ForgeError::tooling(
            763,
            format!("project name `{raw}` exceeds maximum length of 128 characters"),
        ));
    }
    if raw.contains('\0')
        || raw.contains("..")
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains(':')
    {
        return Err(ForgeError::tooling(
            763,
            format!(
                "project name `{raw}` contains forbidden path traversal or separator characters"
            ),
        ));
    }
    if is_windows_reserved_device_name(raw) {
        return Err(ForgeError::tooling(
            763,
            format!("project name `{raw}` is a reserved Windows device name"),
        ));
    }

    let mut chars = raw.chars();
    let first = chars
        .next()
        .ok_or_else(|| ForgeError::tooling(763, "project name must not be empty"))?;
    if !first.is_ascii_alphabetic() {
        return Err(ForgeError::tooling(
            763,
            format!(
                "project name `{raw}` must start with an ASCII letter (valid Rust/C# identifier)"
            ),
        ));
    }
    if raw.ends_with('-') {
        return Err(ForgeError::tooling(
            763,
            format!("project name `{raw}` must not end with `-`"),
        ));
    }
    if !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_') {
        return Err(ForgeError::tooling(
            763,
            format!(
                "project name `{raw}` contains invalid identifier characters (allowed: ASCII letters, digits, `-`, `_`)"
            ),
        ));
    }

    Ok(raw.to_owned())
}

/// Validates that a target output directory path does not contain path traversal (`..`)
/// components or Windows reserved device names in any normal path component.
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if `dir` contains `..` or a Windows reserved device name.
pub fn validate_target_path_safety(dir: &Path) -> Result<()> {
    let raw = dir.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(ForgeError::tooling(
            764,
            "target directory path must not be empty or contain NUL bytes",
        ));
    }

    for component in dir.components() {
        match component {
            Component::ParentDir => {
                return Err(ForgeError::tooling(
                    764,
                    format!(
                        "target path `{}` must not contain parent directory traversal (`..`)",
                        dir.display()
                    ),
                ));
            }
            Component::Normal(part) => {
                let text = part.to_string_lossy();
                if is_windows_reserved_device_name(&text) {
                    return Err(ForgeError::tooling(
                        764,
                        format!(
                            "target path `{}` contains reserved Windows device name `{text}`",
                            dir.display()
                        ),
                    ));
                }
            }
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
        }
    }

    Ok(())
}

impl ForgeManifest {
    /// Constructs a validated [`ForgeManifest`] using FORGE defaults (`version = "0.1.0"`,
    /// `license = "PolyForm-Noncommercial-1.0.0"`).
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] if `name` fails [`validate_project_name`].
    pub fn new(name: &str, kind: ManifestProjectKind, tier: RuntimeTier) -> Result<Self> {
        let validated_name = validate_project_name(name)?;
        Ok(Self {
            project: ProjectManifestSection {
                name: validated_name,
                version: String::from(DEFAULT_MANIFEST_VERSION),
                kind,
            },
            runtime: RuntimeManifestSection { tier },
            packaging: PackagingManifestSection {
                license: String::from(EXPECTED_WORKSPACE_LICENSE),
            },
        })
    }

    /// Serializes this manifest into canonical deterministic `forge.toml` text.
    pub fn to_toml_string(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "[project]");
        let _ = writeln!(out, "name = \"{}\"", escape_toml_basic(&self.project.name));
        let _ = writeln!(
            out,
            "version = \"{}\"",
            escape_toml_basic(&self.project.version)
        );
        let _ = writeln!(out, "kind = \"{}\"", self.project.kind.as_str());
        let _ = writeln!(out);
        let _ = writeln!(out, "[runtime]");
        let _ = writeln!(out, "tier = \"{}\"", self.runtime.tier.as_str());
        let _ = writeln!(out);
        let _ = writeln!(out, "[packaging]");
        let _ = writeln!(
            out,
            "license = \"{}\"",
            escape_toml_basic(&self.packaging.license)
        );
        out
    }

    /// Parses and validates a `forge.toml` manifest string, returning a single structured
    /// [`ForgeError`] with line numbers on failure.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] listing all line-numbered diagnostics if parsing
    /// or validation fails.
    pub fn parse(content: &str) -> Result<Self> {
        parse_manifest_detailed(content).map_err(|diagnostics| {
            let summary = diagnostics
                .iter()
                .map(|d| format!("line {}: {}", d.line, d.message))
                .collect::<Vec<_>>()
                .join("; ");
            ForgeError::tooling(765, format!("invalid forge.toml: {summary}"))
        })
    }

    /// Reads and validates a `forge.toml` file from disk.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] if reading or validating `path` fails.
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|err| {
            ForgeError::tooling(765, "failed to read forge.toml")
                .with_context(path.display().to_string())
                .with_source(err)
        })?;
        Self::parse(&content).map_err(|err| err.with_context(path.display().to_string()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestSection {
    Project,
    Runtime,
    Packaging,
}

#[derive(Default)]
struct ParsedFields {
    project_line: Option<usize>,
    runtime_line: Option<usize>,
    packaging_line: Option<usize>,
    name: Option<String>,
    version: Option<String>,
    kind: Option<ManifestProjectKind>,
    tier: Option<RuntimeTier>,
    license: Option<String>,
}

/// Parses and validates `forge.toml` content, returning all structured line-numbered
/// [`ManifestDiagnostic`] errors if the manifest is malformed.
///
/// # Errors
///
/// Returns `Err(Vec<ManifestDiagnostic>)` containing one or more 1-based line-numbered
/// validation errors when syntax or schema validation fails.
pub fn parse_manifest_detailed(
    content: &str,
) -> core::result::Result<ForgeManifest, Vec<ManifestDiagnostic>> {
    let mut diagnostics = Vec::new();
    let mut current_section: Option<ManifestSection> = None;
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
    let mut fields = ParsedFields::default();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = match strip_comment_checked(raw_line) {
            Ok(s) => s.trim(),
            Err(msg) => {
                diagnostics.push(ManifestDiagnostic {
                    line: line_no,
                    message: msg,
                });
                continue;
            }
        };

        if stripped.is_empty() {
            continue;
        }

        if stripped.starts_with('[') {
            handle_section_header(
                stripped,
                line_no,
                &mut current_section,
                &mut fields,
                &mut diagnostics,
            );
            continue;
        }

        handle_key_value_line(
            stripped,
            line_no,
            current_section,
            &mut seen_keys,
            &mut fields,
            &mut diagnostics,
        );
    }

    finalize_manifest(fields, &mut diagnostics)
}

fn handle_section_header(
    line: &str,
    line_no: usize,
    current_section: &mut Option<ManifestSection>,
    fields: &mut ParsedFields,
    diagnostics: &mut Vec<ManifestDiagnostic>,
) {
    if !line.ends_with(']') {
        diagnostics.push(ManifestDiagnostic {
            line: line_no,
            message: format!("malformed section header `{line}`: missing closing `]`"),
        });
        return;
    }

    let section_name = line[1..line.len() - 1].trim();
    match section_name {
        "project" => {
            if fields.project_line.is_some() {
                diagnostics.push(ManifestDiagnostic {
                    line: line_no,
                    message: String::from("duplicate `[project]` section"),
                });
            } else {
                fields.project_line = Some(line_no);
            }
            *current_section = Some(ManifestSection::Project);
        }
        "runtime" => {
            if fields.runtime_line.is_some() {
                diagnostics.push(ManifestDiagnostic {
                    line: line_no,
                    message: String::from("duplicate `[runtime]` section"),
                });
            } else {
                fields.runtime_line = Some(line_no);
            }
            *current_section = Some(ManifestSection::Runtime);
        }
        "packaging" => {
            if fields.packaging_line.is_some() {
                diagnostics.push(ManifestDiagnostic {
                    line: line_no,
                    message: String::from("duplicate `[packaging]` section"),
                });
            } else {
                fields.packaging_line = Some(line_no);
            }
            *current_section = Some(ManifestSection::Packaging);
        }
        other => {
            diagnostics.push(ManifestDiagnostic {
                line: line_no,
                message: format!(
                    "unknown section `[{other}]` (expected `[project]`, `[runtime]`, or `[packaging]`)"
                ),
            });
            *current_section = None;
        }
    }
}

fn handle_key_value_line(
    line: &str,
    line_no: usize,
    current_section: Option<ManifestSection>,
    seen_keys: &mut BTreeSet<String>,
    fields: &mut ParsedFields,
    diagnostics: &mut Vec<ManifestDiagnostic>,
) {
    let Some(section) = current_section else {
        diagnostics.push(ManifestDiagnostic {
            line: line_no,
            message: String::from("key-value assignment outside of a valid manifest section"),
        });
        return;
    };

    let Some((raw_key, raw_val)) = line.split_once('=') else {
        diagnostics.push(ManifestDiagnostic {
            line: line_no,
            message: format!("expected `key = \"value\"` assignment, found `{line}`"),
        });
        return;
    };

    let key = raw_key.trim();
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        diagnostics.push(ManifestDiagnostic {
            line: line_no,
            message: format!("invalid manifest key `{key}`"),
        });
        return;
    }

    let section_label = match section {
        ManifestSection::Project => "project",
        ManifestSection::Runtime => "runtime",
        ManifestSection::Packaging => "packaging",
    };
    let full_key = format!("{section_label}.{key}");
    if !seen_keys.insert(full_key.clone()) {
        diagnostics.push(ManifestDiagnostic {
            line: line_no,
            message: format!("duplicate key `{full_key}`"),
        });
        return;
    }

    let value = match parse_toml_quoted_string(raw_val.trim()) {
        Ok(v) => v,
        Err(msg) => {
            diagnostics.push(ManifestDiagnostic {
                line: line_no,
                message: format!("invalid value for `{full_key}`: {msg}"),
            });
            return;
        }
    };

    match (section, key) {
        (ManifestSection::Project, "name") => match validate_project_name(&value) {
            Ok(valid) => fields.name = Some(valid),
            Err(err) => diagnostics.push(ManifestDiagnostic {
                line: line_no,
                message: err.message().to_owned(),
            }),
        },
        (ManifestSection::Project, "version") => {
            if is_valid_semver_version(&value) {
                fields.version = Some(value);
            } else {
                diagnostics.push(ManifestDiagnostic {
                    line: line_no,
                    message: format!(
                        "invalid semantic version `{value}` (expected `MAJOR.MINOR.PATCH`)"
                    ),
                });
            }
        }
        (ManifestSection::Project, "kind") => match ManifestProjectKind::parse(&value) {
            Ok(kind) => fields.kind = Some(kind),
            Err(err) => diagnostics.push(ManifestDiagnostic {
                line: line_no,
                message: err.message().to_owned(),
            }),
        },
        (ManifestSection::Runtime, "tier") => match RuntimeTier::parse(&value) {
            Ok(tier) => fields.tier = Some(tier),
            Err(err) => diagnostics.push(ManifestDiagnostic {
                line: line_no,
                message: err.message().to_owned(),
            }),
        },
        (ManifestSection::Packaging, "license") => {
            if value.trim().is_empty() {
                diagnostics.push(ManifestDiagnostic {
                    line: line_no,
                    message: String::from("packaging.license must not be empty"),
                });
            } else {
                fields.license = Some(value);
            }
        }
        _ => diagnostics.push(ManifestDiagnostic {
            line: line_no,
            message: format!("unknown key `{key}` in `[{section_label}]`"),
        }),
    }
}

fn finalize_manifest(
    fields: ParsedFields,
    diagnostics: &mut Vec<ManifestDiagnostic>,
) -> core::result::Result<ForgeManifest, Vec<ManifestDiagnostic>> {
    let project_line = fields.project_line.unwrap_or(1);
    let runtime_line = fields.runtime_line.unwrap_or(1);
    let packaging_line = fields.packaging_line.unwrap_or(1);

    if fields.project_line.is_none() {
        diagnostics.push(ManifestDiagnostic {
            line: 1,
            message: String::from("missing required `[project]` section"),
        });
    } else {
        if fields.name.is_none()
            && !has_diag_mentioning(diagnostics, "project.name", "project name")
        {
            diagnostics.push(ManifestDiagnostic {
                line: project_line,
                message: String::from("missing required field `project.name`"),
            });
        }
        if fields.version.is_none()
            && !has_diag_mentioning(diagnostics, "project.version", "semantic version")
        {
            diagnostics.push(ManifestDiagnostic {
                line: project_line,
                message: String::from("missing required field `project.version`"),
            });
        }
        if fields.kind.is_none()
            && !has_diag_mentioning(diagnostics, "project.kind", "invalid project kind")
        {
            diagnostics.push(ManifestDiagnostic {
                line: project_line,
                message: String::from("missing required field `project.kind`"),
            });
        }
    }

    if fields.runtime_line.is_none() {
        diagnostics.push(ManifestDiagnostic {
            line: 1,
            message: String::from("missing required `[runtime]` section"),
        });
    } else if fields.tier.is_none()
        && !has_diag_mentioning(diagnostics, "runtime.tier", "invalid runtime tier")
    {
        diagnostics.push(ManifestDiagnostic {
            line: runtime_line,
            message: String::from("missing required field `runtime.tier`"),
        });
    }

    if fields.packaging_line.is_none() {
        diagnostics.push(ManifestDiagnostic {
            line: 1,
            message: String::from("missing required `[packaging]` section"),
        });
    } else if fields.license.is_none()
        && !has_diag_mentioning(diagnostics, "packaging.license", "packaging.license")
    {
        diagnostics.push(ManifestDiagnostic {
            line: packaging_line,
            message: String::from("missing required field `packaging.license`"),
        });
    }

    if !diagnostics.is_empty() {
        return Err(core::mem::take(diagnostics));
    }

    Ok(ForgeManifest {
        project: ProjectManifestSection {
            name: fields.name.unwrap_or_default(),
            version: fields.version.unwrap_or_default(),
            kind: fields.kind.unwrap_or_default(),
        },
        runtime: RuntimeManifestSection {
            tier: fields.tier.unwrap_or_default(),
        },
        packaging: PackagingManifestSection {
            license: fields.license.unwrap_or_default(),
        },
    })
}

fn has_diag_mentioning(diags: &[ManifestDiagnostic], needle_a: &str, needle_b: &str) -> bool {
    diags
        .iter()
        .any(|d| d.message.contains(needle_a) || d.message.contains(needle_b))
}

fn is_valid_semver_version(value: &str) -> bool {
    let core = value.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

fn strip_comment_checked(line: &str) -> core::result::Result<&str, String> {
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
            '#' if !in_quotes => return Ok(&line[..idx]),
            _ => {}
        }
    }
    if in_quotes {
        return Err(String::from("unterminated double-quoted string literal"));
    }
    Ok(line)
}

fn parse_toml_quoted_string(raw: &str) -> core::result::Result<String, String> {
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Err(format!("expected double-quoted string, found `{raw}`"));
    };

    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    return Err(format!("unsupported escape sequence `\\{other}`"));
                }
                None => return Err(String::from("trailing backslash in string literal")),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn escape_toml_basic(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

/// Executes `forge init` according to `options` and returns an [`InitReport`].
///
/// When `options.dry_run` is `true`, validates all arguments and renders `forge.toml`
/// without creating directories or writing any files to disk.
///
/// # Errors
///
/// Returns a structured [`ForgeError`] if the project name, kind, tier, or target path is
/// invalid, if `forge.toml` already exists without `--force`, or if filesystem I/O fails.
pub fn run_init(options: &InitCliOptions) -> Result<InitReport> {
    let target_dir = options.dir.clone().unwrap_or_else(|| PathBuf::from("."));
    validate_target_path_safety(&target_dir)?;

    let kind = match options.kind.as_deref() {
        Some(raw) => ManifestProjectKind::parse(raw)?,
        None => ManifestProjectKind::default(),
    };
    let tier = match options.tier.as_deref() {
        Some(raw) => RuntimeTier::parse(raw)?,
        None => RuntimeTier::default(),
    };

    let raw_name = resolve_init_project_name(options.name.as_deref(), &target_dir)?;
    let manifest = ForgeManifest::new(&raw_name, kind, tier)?;
    let rendered_toml = manifest.to_toml_string();
    let manifest_path = target_dir.join("forge.toml");

    if manifest_path.exists() && !options.force && !options.dry_run {
        return Err(ForgeError::tooling(
            766,
            "forge.toml already exists in target directory; pass --force to overwrite",
        )
        .with_context(manifest_path.display().to_string()));
    }

    if !options.dry_run {
        fs::create_dir_all(&target_dir).map_err(|err| {
            ForgeError::tooling(767, "failed to create target directory for `forge init`")
                .with_context(target_dir.display().to_string())
                .with_source(err)
        })?;
        fs::write(&manifest_path, &rendered_toml).map_err(|err| {
            ForgeError::tooling(768, "failed to write forge.toml")
                .with_context(manifest_path.display().to_string())
                .with_source(err)
        })?;
    }

    Ok(InitReport {
        dry_run: options.dry_run,
        written: !options.dry_run,
        project_dir: target_dir.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
        bytes: rendered_toml.len(),
        manifest,
        rendered_toml,
    })
}

fn resolve_init_project_name(explicit: Option<&str>, target_dir: &Path) -> Result<String> {
    if let Some(name) = explicit {
        return validate_project_name(name);
    }

    let derived = target_dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .map(ToOwned::to_owned)
        .or_else(|| {
            std::env::current_dir().ok().and_then(|cwd| {
                cwd.file_name()
                    .and_then(|s| s.to_str())
                    .map(ToOwned::to_owned)
            })
        });

    let candidate = derived.ok_or_else(|| {
        ForgeError::tooling(
            763,
            "could not infer project name from target directory; pass --name <name>",
        )
        .with_context(target_dir.display().to_string())
    })?;
    validate_project_name(&candidate)
}

/// Formats an [`InitReport`] for human-readable terminal output.
pub fn format_init_text(report: &InitReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Init ===");
    let _ = writeln!(
        out,
        "{:<18} {}",
        "Mode:",
        if report.dry_run {
            "DRY-RUN (no files written)"
        } else {
            "WRITTEN"
        }
    );
    let _ = writeln!(out, "{:<18} {}", "Project:", report.manifest.project.name);
    let _ = writeln!(
        out,
        "{:<18} {}",
        "Kind:",
        report.manifest.project.kind.as_str()
    );
    let _ = writeln!(
        out,
        "{:<18} {}",
        "Runtime Tier:",
        report.manifest.runtime.tier.as_str()
    );
    let _ = writeln!(
        out,
        "{:<18} {}",
        "License:", report.manifest.packaging.license
    );
    let _ = writeln!(
        out,
        "{:<18} {} ({} bytes)",
        "Manifest:", report.manifest_path, report.bytes
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_rejects_windows_reserved_and_traversal_names() -> Result<()> {
        assert_eq!(validate_project_name("my-app")?, "my-app");
        assert_eq!(validate_project_name("Demo_App_2")?, "Demo_App_2");

        for bad in [
            "", "   ", "../evil", "..\\evil", "foo/bar", "foo\\bar", "C:app", "123app", "-bad",
            "bad-", "bad name", "bad!name", "CON", "con", "PRN", "aux", "NUL", "nul", "COM1",
            "com9", "LPT1", "lpt9", "CON.toml", "nul.txt",
        ] {
            assert!(
                validate_project_name(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
        Ok(())
    }

    #[test]
    fn manifest_round_trips_and_reports_line_numbers_on_errors() -> Result<()> {
        let manifest =
            ForgeManifest::new("demo-cli", ManifestProjectKind::CliTool, RuntimeTier::Tier2)?;
        let toml = manifest.to_toml_string();
        let parsed = ForgeManifest::parse(&toml)?;
        assert_eq!(parsed, manifest);

        let bad_toml = "\
[project]
name = \"CON\"
version = \"bad\"
kind = \"invalid-kind\"

[runtime]
tier = \"tier9\"

[packaging]
license = \"\"
";
        let errs = parse_manifest_detailed(bad_toml).err().unwrap_or_default();
        assert!(
            errs.iter()
                .any(|e| e.line == 2 && e.message.contains("reserved Windows"))
        );
        assert!(
            errs.iter()
                .any(|e| e.line == 3 && e.message.contains("semantic version"))
        );
        assert!(
            errs.iter()
                .any(|e| e.line == 4 && e.message.contains("invalid project kind"))
        );
        assert!(
            errs.iter()
                .any(|e| e.line == 7 && e.message.contains("invalid runtime tier"))
        );
        assert!(
            errs.iter()
                .any(|e| e.line == 10 && e.message.contains("packaging.license"))
        );
        Ok(())
    }
}
