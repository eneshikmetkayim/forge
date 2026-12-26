//! CLI binary entrypoint for `forge-inspect`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::process::ExitCode;

use forge_inspect::{inspect_assembly_path, parse_args};

fn main() -> ExitCode {
    let options = match parse_args(std::env::args().skip(1)) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    match inspect_assembly_path(&options.path, options.disasm) {
        Ok(report) => {
            print!("{report}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
