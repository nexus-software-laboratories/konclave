mod authorization;
mod cli;
mod discovery_setup;
mod doctor;
mod encoding;
mod init;
mod installation;
mod local_service_installation;
mod policy;
mod relay_bootstrap;
mod user_presence;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, Command};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Version => print_version(),
        Command::Init(args) => init::run(args)?,
        Command::RelayBootstrap(args) => relay_bootstrap::run(args)?,
        Command::Doctor(args) => doctor::run(args).await?,
        Command::Authorization(args) => authorization::run(args)?,
        Command::Policy(args) => policy::run(args)?,
        Command::UserPresenceHelper(args) => user_presence::run(args)?,
    }
    Ok(())
}

fn print_version() {
    println!("KonclaveCommandLine {}", env!("CARGO_PKG_VERSION"));
}
