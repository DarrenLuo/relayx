//! `relayx-ctl` binary entry point.

use clap::Parser;
use relayx_ctl::{cli::Cli, CtlError};
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let as_json = cli.json;
    match relayx_ctl::execute(cli).await {
        Ok(out) => {
            println!("{}", out);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error: {e}");
            if let CtlError::CommandFailed { json, text, .. } = e {
                if as_json {
                    println!("{json:#}");
                } else {
                    eprintln!("{text}");
                }
            }
            ExitCode::FAILURE
        }
    }
}
