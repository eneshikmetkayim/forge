//! CLI binary entrypoint for `forge-run`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::io::{self, Write};
use std::process;

use forge_run::{parse_args, run_assembly};

fn main() {
    let options = match parse_args(std::env::args().skip(1)) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    };

    match run_assembly(&options) {
        Ok(result) => {
            let _ = io::stdout().flush();
            process::exit(result.exit_code);
        }
        Err(err) => {
            let _ = io::stdout().flush();
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}
