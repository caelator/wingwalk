#![forbid(unsafe_code)]

use std::process::ExitCode;
use wingwalk_cli::{CliError, execute_sync_command, parse_cli_args};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_cli_args(&args) {
        Ok(c) => c,
        Err(CliError::Help(msg)) => {
            println!("{msg}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };

    let result = execute_sync_command(&cmd);

    match result {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
