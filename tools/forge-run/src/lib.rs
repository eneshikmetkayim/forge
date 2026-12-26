//! Library core for the `forge-run` standalone `ForgeCLR` managed assembly runner CLI.
//!
//! `forge-run` loads a managed `.NET 10` `.dll` directly into [`forge_clr::ForgeClrRuntime`],
//! executes its managed entry point purely in Rust without Microsoft's `CoreCLR`, streams
//! managed `System.Console` output to stdout, and exits with the assembly's managed exit
//! code.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::path::PathBuf;

use forge_clr::{
    ExecutionConfig, ExecutionResult, ForgeClrRuntime, ManagedAssembly, StandardHostIo,
};
use forge_foundation::{ForgeError, Result};

/// Parsed CLI options for `forge-run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOptions {
    /// Path to the managed `.dll` assembly to execute.
    pub path: PathBuf,
    /// Execution guardrails applied to the interpreter.
    pub config: ExecutionConfig,
}

const USAGE: &str = "usage: forge-run <path-to-dll> [--max-steps <N>] [--max-depth <N>]";

/// Parses command-line arguments (`<path-to-dll> [--max-steps <N>] [--max-depth <N>]`).
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if required
/// arguments are missing, numeric flags fail to parse, or unknown options are provided.
pub fn parse_args<I, S>(args: I) -> Result<RunOptions>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let mut path: Option<PathBuf> = None;
    let mut config = ExecutionConfig::default();

    while let Some(raw) = iter.next() {
        let arg = raw.as_ref();
        match arg {
            "--max-steps" => {
                let value = iter.next().ok_or_else(|| {
                    ForgeError::tooling(451, "--max-steps requires an integer argument")
                        .with_context(USAGE)
                })?;
                config.max_steps = value.as_ref().parse::<u64>().map_err(|err| {
                    ForgeError::tooling(
                        452,
                        format!("invalid --max-steps value: {}", value.as_ref()),
                    )
                    .with_context(USAGE)
                    .with_source(err)
                })?;
            }
            "--max-depth" => {
                let value = iter.next().ok_or_else(|| {
                    ForgeError::tooling(453, "--max-depth requires an integer argument")
                        .with_context(USAGE)
                })?;
                config.max_call_depth = value.as_ref().parse::<usize>().map_err(|err| {
                    ForgeError::tooling(
                        454,
                        format!("invalid --max-depth value: {}", value.as_ref()),
                    )
                    .with_context(USAGE)
                    .with_source(err)
                })?;
            }
            flag if flag.starts_with('-') => {
                return Err(
                    ForgeError::tooling(455, format!("unrecognized option: {flag}"))
                        .with_context(USAGE),
                );
            }
            positional => {
                if path.is_some() {
                    return Err(ForgeError::tooling(
                        456,
                        format!("unexpected extra positional argument: {positional}"),
                    )
                    .with_context(USAGE));
                }
                path = Some(PathBuf::from(positional));
            }
        }
    }

    let path = path.ok_or_else(|| {
        ForgeError::tooling(450, "missing managed assembly path argument").with_context(USAGE)
    })?;

    Ok(RunOptions { path, config })
}

/// Loads and executes the managed assembly specified by `options`, streaming output to real
/// process `stdout`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if loading or managed execution fails.
pub fn run_assembly(options: &RunOptions) -> Result<ExecutionResult> {
    let assembly = ManagedAssembly::from_file(&options.path)?;
    let mut runtime = ForgeClrRuntime::with_host_io(options.config, StandardHostIo::new());
    runtime.execute_entry_point(&assembly)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_cli_options_and_rejects_bad_arguments() -> Result<()> {
        let opts = parse_args(["app.dll"])?;
        assert_eq!(opts.path, PathBuf::from("app.dll"));
        assert_eq!(opts.config, ExecutionConfig::default());

        let custom = parse_args(["--max-steps", "500", "--max-depth", "16", "app.dll"])?;
        assert_eq!(custom.path, PathBuf::from("app.dll"));
        assert_eq!(custom.config.max_steps, 500);
        assert_eq!(custom.config.max_call_depth, 16);

        assert!(parse_args::<[&str; 0], &str>([]).is_err());
        assert!(parse_args(["--max-steps"]).is_err());
        assert!(parse_args(["--max-steps", "abc", "app.dll"]).is_err());
        assert!(parse_args(["--unknown", "app.dll"]).is_err());
        assert!(parse_args(["a.dll", "b.dll"]).is_err());
        Ok(())
    }
}
