//! Command-line entry point for versioned schema migrations.
#![forbid(unsafe_code)]

mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    match cli::run(std::env::args_os().skip(1)) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("sylphx-migrate: {message}");
            ExitCode::FAILURE
        }
    }
}
