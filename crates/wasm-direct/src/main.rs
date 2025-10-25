#![feature(unsafe_cell_access)]

mod broker;
mod gateway;
mod launch;
mod metrics;
mod plugin;
mod proto;
mod watcher;
mod worker;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Broker(self::broker::Args),
    Gateway(self::gateway::Args),
    Launch(self::launch::Args),
}

#[cfg_attr(feature = "clap", group(skip))]
fn main() {
    // Parse command-line arguments
    let Args { command } = Args::parse();

    // Handle the selected command
    match command {
        Command::Broker(args) => args.handle(),
        Command::Gateway(args) => args.handle(),
        Command::Launch(args) => args.handle(),
    }
}
