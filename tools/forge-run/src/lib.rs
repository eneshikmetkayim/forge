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
    DEFAULT_HOT_CALL_THRESHOLD, ExecutionConfig, ExecutionMode, ExecutionResult, ForgeClrRuntime,
    ManagedAssembly, StandardHostIo, TieredConfig,
};
use forge_foundation::{ForgeError, Result};

/// Parsed CLI options for `forge-run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOptions {
    /// Path to the managed `.dll` assembly to execute.
    pub path: PathBuf,
    /// Execution guardrails applied to `ForgeCLR`.
    pub config: ExecutionConfig,
    /// Execution backend mode (`InterpreterOnly`, `JitWithInterpreterFallback`, or `TieredJit`).
    pub execution_mode: ExecutionMode,
}

const USAGE: &str = "usage: forge-run <path-to-dll> [--interpreter|--jit|--tiered] [--hot-threshold <N>] [--max-steps <N>] [--max-depth <N>]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModeFlag {
    Interpreter,
    Jit,
    Tiered,
}

/// Parses command-line arguments
/// (`<path-to-dll> [--interpreter|--jit|--tiered] [--hot-threshold <N>] [--max-steps <N>] [--max-depth <N>]`).
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if required
/// arguments are missing, numeric flags fail to parse, conflicting execution modes are
/// supplied, or unknown options are provided.
pub fn parse_args<I, S>(args: I) -> Result<RunOptions>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let mut path: Option<PathBuf> = None;
    let mut config = ExecutionConfig::default();
    let mut mode_flag: Option<ModeFlag> = None;
    let mut hot_threshold: Option<u32> = None;

    while let Some(raw) = iter.next() {
        let arg = raw.as_ref();
        match arg {
            "--interpreter" => {
                set_mode_flag(&mut mode_flag, ModeFlag::Interpreter)?;
            }
            "--jit" => {
                set_mode_flag(&mut mode_flag, ModeFlag::Jit)?;
            }
            "--tiered" => {
                set_mode_flag(&mut mode_flag, ModeFlag::Tiered)?;
            }
            "--hot-threshold" => {
                let value = iter.next().ok_or_else(|| {
                    ForgeError::tooling(457, "--hot-threshold requires an integer argument")
                        .with_context(USAGE)
                })?;
                hot_threshold = Some(parse_u32_flag("--hot-threshold", value.as_ref())?);
            }
            other if other.starts_with("--hot-threshold=") => {
                let value = other.trim_start_matches("--hot-threshold=");
                hot_threshold = Some(parse_u32_flag("--hot-threshold", value)?);
            }
            "--max-steps" => {
                let value = iter.next().ok_or_else(|| {
                    ForgeError::tooling(451, "--max-steps requires an integer argument")
                        .with_context(USAGE)
                })?;
                config.max_steps = parse_u64_flag("--max-steps", value.as_ref())?;
            }
            other if other.starts_with("--max-steps=") => {
                let value = other.trim_start_matches("--max-steps=");
                config.max_steps = parse_u64_flag("--max-steps", value)?;
            }
            "--max-depth" => {
                let value = iter.next().ok_or_else(|| {
                    ForgeError::tooling(453, "--max-depth requires an integer argument")
                        .with_context(USAGE)
                })?;
                config.max_call_depth = parse_usize_flag("--max-depth", value.as_ref())?;
            }
            other if other.starts_with("--max-depth=") => {
                let value = other.trim_start_matches("--max-depth=");
                config.max_call_depth = parse_usize_flag("--max-depth", value)?;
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

    let execution_mode = resolve_execution_mode(mode_flag, hot_threshold)?;

    let path = path.ok_or_else(|| {
        ForgeError::tooling(450, "missing managed assembly path argument").with_context(USAGE)
    })?;

    Ok(RunOptions {
        path,
        config,
        execution_mode,
    })
}

fn set_mode_flag(slot: &mut Option<ModeFlag>, next: ModeFlag) -> Result<()> {
    if let Some(prev) = *slot
        && prev != next
    {
        return Err(ForgeError::tooling(
            458,
            "conflicting execution mode flags: choose at most one of --interpreter, --jit, or --tiered",
        )
        .with_context(USAGE));
    }
    *slot = Some(next);
    Ok(())
}

fn resolve_execution_mode(
    mode_flag: Option<ModeFlag>,
    hot_threshold: Option<u32>,
) -> Result<ExecutionMode> {
    if hot_threshold.is_some() && mode_flag != Some(ModeFlag::Tiered) {
        return Err(
            ForgeError::tooling(459, "--hot-threshold requires --tiered execution mode")
                .with_context(USAGE),
        );
    }

    Ok(match mode_flag.unwrap_or(ModeFlag::Interpreter) {
        ModeFlag::Interpreter => ExecutionMode::InterpreterOnly,
        ModeFlag::Jit => ExecutionMode::JitWithInterpreterFallback,
        ModeFlag::Tiered => ExecutionMode::TieredJit(TieredConfig::new(
            hot_threshold.unwrap_or(DEFAULT_HOT_CALL_THRESHOLD),
        )),
    })
}

fn parse_u32_flag(flag: &str, raw: &str) -> Result<u32> {
    raw.parse::<u32>().map_err(|err| {
        ForgeError::tooling(460, format!("invalid {flag} value: {raw}"))
            .with_context(USAGE)
            .with_source(err)
    })
}

fn parse_u64_flag(flag: &str, raw: &str) -> Result<u64> {
    raw.parse::<u64>().map_err(|err| {
        ForgeError::tooling(452, format!("invalid {flag} value: {raw}"))
            .with_context(USAGE)
            .with_source(err)
    })
}

fn parse_usize_flag(flag: &str, raw: &str) -> Result<usize> {
    raw.parse::<usize>().map_err(|err| {
        ForgeError::tooling(454, format!("invalid {flag} value: {raw}"))
            .with_context(USAGE)
            .with_source(err)
    })
}

/// Loads and executes the managed assembly specified by `options`, streaming output to real
/// process `stdout`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if loading or managed execution fails.
pub fn run_assembly(options: &RunOptions) -> Result<ExecutionResult> {
    let assembly = ManagedAssembly::from_file(&options.path)?;
    let mut runtime = ForgeClrRuntime::with_host_io(options.config, StandardHostIo::new())
        .with_execution_mode(options.execution_mode);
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
        assert_eq!(opts.execution_mode, ExecutionMode::InterpreterOnly);

        let interp = parse_args(["--interpreter", "app.dll"])?;
        assert_eq!(interp.execution_mode, ExecutionMode::InterpreterOnly);

        let jit = parse_args(["--jit", "app.dll"])?;
        assert_eq!(
            jit.execution_mode,
            ExecutionMode::JitWithInterpreterFallback
        );

        let tiered_default = parse_args(["--tiered", "app.dll"])?;
        assert_eq!(
            tiered_default.execution_mode,
            ExecutionMode::TieredJit(TieredConfig::new(DEFAULT_HOT_CALL_THRESHOLD))
        );

        let tiered_custom = parse_args(["--tiered", "--hot-threshold", "2", "app.dll"])?;
        assert_eq!(
            tiered_custom.execution_mode,
            ExecutionMode::TieredJit(TieredConfig::new(2))
        );

        let tiered_eq = parse_args(["--tiered", "--hot-threshold=7", "app.dll"])?;
        assert_eq!(
            tiered_eq.execution_mode,
            ExecutionMode::TieredJit(TieredConfig::new(7))
        );

        let custom = parse_args(["--max-steps", "500", "--max-depth", "16", "app.dll"])?;
        assert_eq!(custom.path, PathBuf::from("app.dll"));
        assert_eq!(custom.config.max_steps, 500);
        assert_eq!(custom.config.max_call_depth, 16);

        assert!(parse_args::<[&str; 0], &str>([]).is_err());
        assert!(parse_args(["--max-steps"]).is_err());
        assert!(parse_args(["--max-steps", "abc", "app.dll"]).is_err());
        assert!(parse_args(["--jit", "--tiered", "app.dll"]).is_err());
        assert!(parse_args(["--interpreter", "--jit", "app.dll"]).is_err());
        assert!(parse_args(["--hot-threshold", "2", "app.dll"]).is_err());
        assert!(parse_args(["--jit", "--hot-threshold", "2", "app.dll"]).is_err());
        assert!(parse_args(["--tiered", "--hot-threshold", "abc", "app.dll"]).is_err());
        assert!(parse_args(["--unknown", "app.dll"]).is_err());
        assert!(parse_args(["a.dll", "b.dll"]).is_err());
        Ok(())
    }
}
