//! CLI argument parser and command dispatcher for the `forge-pack` binary.

use core::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use forge_foundation::{ForgeError, Result};
use serde::Serialize;

use crate::bundle::{
    PortableBundleSpec, create_portable_bundle, extract_portable_bundle, verify_portable_bundle,
};
use crate::manifest::{
    DEFAULT_MIN_WINDOWS_11_VERSION, MsixManifestSpec, generate_appx_manifest,
    validate_appx_manifest,
};
use crate::{ERR_PACK_INVALID_ARGUMENT, ERR_PACK_IO};

/// Parsed arguments for `forge-pack bundle`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleArgs {
    /// Input directory to package.
    pub input: PathBuf,
    /// Output directory for `<name>-<version>.zip` and `SHA256SUMS.txt`.
    pub output: PathBuf,
    /// Package name.
    pub name: String,
    /// Package semantic version.
    pub version: String,
    /// Optional path to `LICENSE` file to validate and stage at bundle root.
    pub license_file: Option<PathBuf>,
    /// Optional path to `THIRD_PARTY_NOTICES.txt` to validate and stage at bundle root.
    pub third_party_notices: Option<PathBuf>,
    /// Require a validated `LICENSE` or `LICENSE.txt` in the final bundle before sealing.
    pub require_license: bool,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed arguments for `forge-pack verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyArgs {
    /// Path to the portable `.zip` bundle.
    pub bundle: PathBuf,
    /// Path to `SHA256SUMS.txt`.
    pub checksums: PathBuf,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed arguments for `forge-pack extract`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractArgs {
    /// Path to the portable `.zip` bundle.
    pub bundle: PathBuf,
    /// Path to `SHA256SUMS.txt`.
    pub checksums: PathBuf,
    /// Destination directory where verified payload files are unpacked.
    pub output: PathBuf,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed arguments for `forge-pack manifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestArgs {
    /// Identity `Name`.
    pub name: String,
    /// Identity `Publisher` (`CN=...`).
    pub publisher: String,
    /// Strict 4-part MSIX `Version`.
    pub version: String,
    /// Package-relative `.exe` path.
    pub executable: String,
    /// Application `DisplayName`.
    pub display_name: String,
    /// Output path for `AppxManifest.xml`.
    pub output: PathBuf,
    /// Optional minimum Windows 11 OS version (defaults to `10.0.22000.0`).
    pub min_version: String,
    /// Include `<rescap:Capability Name="runFullTrust" />` (defaults to `true`).
    pub run_full_trust: bool,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Parsed `forge-pack` CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Print CLI help usage text.
    Help,
    /// Print `forge-pack` version.
    Version,
    /// Create a deterministic portable ZIP bundle + `SHA256SUMS.txt`.
    Bundle(BundleArgs),
    /// Verify a portable ZIP bundle against `SHA256SUMS.txt`.
    Verify(VerifyArgs),
    /// Verify and extract a portable ZIP bundle into a target directory.
    Extract(ExtractArgs),
    /// Generate and validate a Windows 11 `AppxManifest.xml`.
    Manifest(ManifestArgs),
}

/// Rendered output and exit code from [`execute_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOutput {
    /// Text written to stdout.
    pub stdout: String,
    /// Process exit code (`0` on success).
    pub exit_code: i32,
}

#[derive(Debug, Serialize)]
struct ManifestCliReport {
    output_path: String,
    name: String,
    publisher: String,
    version: String,
    processor_architecture: String,
    target_device_family: String,
    min_version: String,
    executable: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry_point: Option<String>,
    run_full_trust: bool,
    valid: bool,
}

/// Parses `forge-pack` command-line arguments (excluding `argv[0]`).
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] on unknown subcommands, missing required flags,
/// or unrecognized options.
pub fn parse_args<I, S>(args: I) -> Result<CliCommand>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let items: Vec<String> = args.into_iter().map(Into::into).collect();
    let Some(first) = items.first().map(String::as_str) else {
        return Ok(CliCommand::Help);
    };

    match first {
        "-h" | "--help" | "help" => Ok(CliCommand::Help),
        "-V" | "--version" | "version" => Ok(CliCommand::Version),
        "bundle" => parse_bundle_args(&items[1..]),
        "verify" => parse_verify_args(&items[1..]),
        "extract" => parse_extract_args(&items[1..]),
        "manifest" => parse_manifest_args(&items[1..]),
        other => Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "unknown subcommand `{other}` (expected `bundle`, `verify`, `extract`, or `manifest`)"
            ),
        )),
    }
}

/// Executes a parsed [`CliCommand`] and returns its rendered [`CliOutput`].
///
/// # Errors
///
/// Propagates structured packaging, verification, manifest, or I/O errors.
pub fn execute_command(command: CliCommand) -> Result<CliOutput> {
    match command {
        CliCommand::Help => Ok(CliOutput {
            stdout: help_text(),
            exit_code: 0,
        }),
        CliCommand::Version => Ok(CliOutput {
            stdout: format!("forge-pack {}\n", env!("CARGO_PKG_VERSION")),
            exit_code: 0,
        }),
        CliCommand::Bundle(args) => execute_bundle(args),
        CliCommand::Verify(args) => execute_verify(&args),
        CliCommand::Extract(args) => execute_extract(&args),
        CliCommand::Manifest(args) => execute_manifest(args),
    }
}

fn execute_bundle(args: BundleArgs) -> Result<CliOutput> {
    let spec = PortableBundleSpec {
        input_dir: args.input,
        output_dir: args.output,
        name: args.name,
        version: args.version,
        license_file: args.license_file,
        third_party_notices: args.third_party_notices,
        require_license: args.require_license,
    };
    let report = create_portable_bundle(&spec)?;
    let stdout = if args.json {
        serialize_json(&report)?
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "Created portable bundle: {}", report.bundle_path);
        let _ = writeln!(out, "Checksums manifest:      {}", report.checksums_path);
        let _ = writeln!(out, "Archive SHA-256:         {}", report.bundle_sha256);
        let _ = writeln!(out, "Entries packaged:        {}", report.entries.len());
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn execute_verify(args: &VerifyArgs) -> Result<CliOutput> {
    let report = verify_portable_bundle(&args.bundle, &args.checksums)?;
    let stdout = if args.json {
        serialize_json(&report)?
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "Verified bundle:  {}", report.bundle_path);
        let _ = writeln!(out, "Archive SHA-256:  {}", report.bundle_sha256);
        let _ = writeln!(out, "Entries verified: {}", report.verified_entry_count);
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn execute_extract(args: &ExtractArgs) -> Result<CliOutput> {
    let report = extract_portable_bundle(&args.bundle, &args.checksums, &args.output)?;
    let stdout = if args.json {
        serialize_json(&report)?
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "Extracted bundle: {}", report.bundle_path);
        let _ = writeln!(out, "Output directory: {}", report.output_dir);
        let _ = writeln!(out, "Archive SHA-256:  {}", report.bundle_sha256);
        let _ = writeln!(out, "Files extracted:  {}", report.extracted_files.len());
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn execute_manifest(args: ManifestArgs) -> Result<CliOutput> {
    let mut spec = MsixManifestSpec::new_windows11_x64(
        args.name,
        args.publisher,
        args.version,
        args.executable,
        args.display_name,
    );
    spec.min_version = args.min_version;
    spec.run_full_trust = args.run_full_trust;

    let xml = generate_appx_manifest(&spec)?;
    let validated = validate_appx_manifest(&xml)?;

    if let Some(parent) = args.output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            ForgeError::new(
                ERR_PACK_IO,
                format!("failed to create directory `{}`", parent.display()),
            )
            .with_source(err)
        })?;
    }
    fs::write(&args.output, xml.as_bytes()).map_err(|err| {
        ForgeError::new(
            ERR_PACK_IO,
            format!("failed to write AppxManifest `{}`", args.output.display()),
        )
        .with_source(err)
    })?;

    let cli_report = ManifestCliReport {
        output_path: args.output.display().to_string(),
        name: validated.name,
        publisher: validated.publisher,
        version: validated.version,
        processor_architecture: validated.processor_architecture,
        target_device_family: validated.target_device_family,
        min_version: validated.min_version,
        executable: validated.executable,
        entry_point: validated.entry_point,
        run_full_trust: validated.run_full_trust,
        valid: validated.valid,
    };
    let stdout = if args.json {
        serialize_json(&cli_report)?
    } else {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Generated AppxManifest.xml: {}",
            cli_report.output_path
        );
        let _ = writeln!(
            out,
            "Identity: {} v{} ({})",
            cli_report.name, cli_report.version, cli_report.processor_architecture
        );
        let _ = writeln!(out, "Publisher: {}", cli_report.publisher);
        out
    };
    Ok(CliOutput {
        stdout,
        exit_code: 0,
    })
}

fn parse_bundle_args(args: &[String]) -> Result<CliCommand> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut license_file: Option<PathBuf> = None;
    let mut third_party_notices: Option<PathBuf> = None;
    let mut require_license = false;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--input" => input = Some(PathBuf::from(take_value(args, &mut i, "--input")?)),
            "--output" => output = Some(PathBuf::from(take_value(args, &mut i, "--output")?)),
            "--name" => name = Some(take_value(args, &mut i, "--name")?),
            "--version" => version = Some(take_value(args, &mut i, "--version")?),
            "--license-file" => {
                license_file = Some(PathBuf::from(take_value(args, &mut i, "--license-file")?));
            }
            "--third-party-notices" => {
                third_party_notices = Some(PathBuf::from(take_value(
                    args,
                    &mut i,
                    "--third-party-notices",
                )?));
            }
            "--require-license" => require_license = true,
            "--json" => json = true,
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack bundle`"),
                ));
            }
        }
        i += 1;
    }

    Ok(CliCommand::Bundle(BundleArgs {
        input: require_flag(input, "--input", "bundle")?,
        output: require_flag(output, "--output", "bundle")?,
        name: require_flag(name, "--name", "bundle")?,
        version: require_flag(version, "--version", "bundle")?,
        license_file,
        third_party_notices,
        require_license,
        json,
    }))
}

fn parse_verify_args(args: &[String]) -> Result<CliCommand> {
    let mut bundle: Option<PathBuf> = None;
    let mut checksums: Option<PathBuf> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--bundle" => bundle = Some(PathBuf::from(take_value(args, &mut i, "--bundle")?)),
            "--checksums" => {
                checksums = Some(PathBuf::from(take_value(args, &mut i, "--checksums")?));
            }
            "--json" => json = true,
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack verify`"),
                ));
            }
        }
        i += 1;
    }

    Ok(CliCommand::Verify(VerifyArgs {
        bundle: require_flag(bundle, "--bundle", "verify")?,
        checksums: require_flag(checksums, "--checksums", "verify")?,
        json,
    }))
}

fn parse_extract_args(args: &[String]) -> Result<CliCommand> {
    let mut bundle: Option<PathBuf> = None;
    let mut checksums: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--bundle" => bundle = Some(PathBuf::from(take_value(args, &mut i, "--bundle")?)),
            "--checksums" => {
                checksums = Some(PathBuf::from(take_value(args, &mut i, "--checksums")?));
            }
            "--output" => output = Some(PathBuf::from(take_value(args, &mut i, "--output")?)),
            "--json" => json = true,
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack extract`"),
                ));
            }
        }
        i += 1;
    }

    Ok(CliCommand::Extract(ExtractArgs {
        bundle: require_flag(bundle, "--bundle", "extract")?,
        checksums: require_flag(checksums, "--checksums", "extract")?,
        output: require_flag(output, "--output", "extract")?,
        json,
    }))
}

fn parse_manifest_args(args: &[String]) -> Result<CliCommand> {
    let mut name: Option<String> = None;
    let mut publisher: Option<String> = None;
    let mut version: Option<String> = None;
    let mut executable: Option<String> = None;
    let mut display_name: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut min_version = String::from(DEFAULT_MIN_WINDOWS_11_VERSION);
    let mut run_full_trust = true;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--name" => name = Some(take_value(args, &mut i, "--name")?),
            "--publisher" => publisher = Some(take_value(args, &mut i, "--publisher")?),
            "--version" => version = Some(take_value(args, &mut i, "--version")?),
            "--executable" => executable = Some(take_value(args, &mut i, "--executable")?),
            "--display-name" => display_name = Some(take_value(args, &mut i, "--display-name")?),
            "--output" => output = Some(PathBuf::from(take_value(args, &mut i, "--output")?)),
            "--min-version" => min_version = take_value(args, &mut i, "--min-version")?,
            "--no-full-trust" => run_full_trust = false,
            "--json" => json = true,
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_ARGUMENT,
                    format!("unrecognized flag `{other}` for `forge-pack manifest`"),
                ));
            }
        }
        i += 1;
    }

    Ok(CliCommand::Manifest(ManifestArgs {
        name: require_flag(name, "--name", "manifest")?,
        publisher: require_flag(publisher, "--publisher", "manifest")?,
        version: require_flag(version, "--version", "manifest")?,
        executable: require_flag(executable, "--executable", "manifest")?,
        display_name: require_flag(display_name, "--display-name", "manifest")?,
        output: require_flag(output, "--output", "manifest")?,
        min_version,
        run_full_trust,
        json,
    }))
}

fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String> {
    *index += 1;
    args.get(*index).cloned().ok_or_else(|| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("missing value for required option `{flag}`"),
        )
    })
}

fn require_flag<T>(val: Option<T>, flag: &str, subcommand: &str) -> Result<T> {
    val.ok_or_else(|| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("missing required flag `{flag}` for `forge-pack {subcommand}`"),
        )
    })
}

fn serialize_json<T: Serialize>(value: &T) -> Result<String> {
    let mut json = serde_json::to_string_pretty(value).map_err(|err| {
        ForgeError::new(ERR_PACK_INVALID_ARGUMENT, "failed to serialize JSON output")
            .with_source(err)
    })?;
    json.push('\n');
    Ok(json)
}

fn help_text() -> String {
    String::from(
        "forge-pack — Deterministic Windows 11 portable & MSIX manifest packaging tool\n\n\
USAGE:\n\
  forge-pack bundle   --input <dir> --output <dir> --name <pkg> --version <semver> \\\n\
                      [--license-file <path>] [--third-party-notices <path>] [--require-license] [--json]\n\
  forge-pack verify   --bundle <zip> --checksums <SHA256SUMS.txt> [--json]\n\
  forge-pack extract  --bundle <zip> --checksums <SHA256SUMS.txt> --output <dir> [--json]\n\
  forge-pack manifest --name <id> --publisher <CN=...> --version <4-part> \\\n\
                      --executable <exe> --display-name <title> --output <AppxManifest.xml> [--json]\n",
    )
}
