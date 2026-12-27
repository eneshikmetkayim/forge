//! CLI binary entrypoint for `forge-bench`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::io::{self, Write};
use std::process;

use forge_bench::{format_markdown_table, parse_args, render_help, run_benchmarks};

fn main() {
    let options = match parse_args(std::env::args().skip(1)) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    };

    if options.help {
        print!("{}", render_help());
        let _ = io::stdout().flush();
        process::exit(0);
    }

    let json_output = options.json;
    let report = match run_benchmarks(options) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    };

    if json_output {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => {
                println!("{json}");
                let _ = io::stdout().flush();
            }
            Err(err) => {
                eprintln!("error: failed to serialize benchmark JSON report: {err}");
                process::exit(1);
            }
        }
    } else {
        print!("{}", format_markdown_table(&report));
        let _ = io::stdout().flush();
    }
}
