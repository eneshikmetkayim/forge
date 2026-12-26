//! Unified `forge` CLI binary entrypoint.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::io::{self, Write};
use std::process;

use forge_cli::{execute_command, parse_args};

fn main() {
    let command = match parse_args(std::env::args().skip(1)) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    };

    match execute_command(command) {
        Ok(output) => {
            if !output.stdout.is_empty() {
                print!("{}", output.stdout);
            }
            let _ = io::stdout().flush();
            process::exit(output.exit_code);
        }
        Err(err) => {
            let _ = io::stdout().flush();
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}
