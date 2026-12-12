#![forbid(unsafe_code)]

use std::process::ExitCode;
use wingwalk_app::{AppLaunchArgs, LauncherError, run_app};

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let args = match AppLaunchArgs::parse(&raw_args) {
        Ok(a) => a,
        Err(LauncherError::Help(msg)) => {
            println!("{msg}");
            return ExitCode::SUCCESS;
        }
        Err(LauncherError::Usage(msg)) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    match run_app(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wingwalk-app failed: {e}");
            ExitCode::FAILURE
        }
    }
}
