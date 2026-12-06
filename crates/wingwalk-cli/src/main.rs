#![forbid(unsafe_code)]

use std::process::ExitCode;
use wingwalk_cli::{CliCommand, execute_async_command, execute_sync_command, parse_cli_args};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_cli_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };

    let result = match cmd {
        CliCommand::Serve { .. } | CliCommand::App { .. } => {
            match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(execute_async_command(cmd)),
                Err(e) => Err(e.into()),
            }
        }
        sync_cmd => execute_sync_command(&sync_cmd),
    };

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
