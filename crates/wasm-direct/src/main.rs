#![feature(option_get_or_try_insert_with)]

mod bench;
mod gateway;
mod pipe;
mod watcher;

use clap::{Parser, Subcommand};
use wasm_direct_core::RuntimeBuilder;

/// A High-Performance WebAssembly-compatible computing runtime.
#[derive(Debug, Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,

    #[command(flatten)]
    rt: RuntimeBuilder,
}

#[derive(Debug, Subcommand)]
enum Command {
    Bench(self::bench::Builder),
    Gateway(self::gateway::Builder),
    Pipe(self::pipe::Builder),
}

fn main() {
    // parse command-line arguments
    let Args { command, rt } = Args::parse();

    // handle the selected command
    let result = match command {
        Command::Bench(args) => args.handle(rt),
        Command::Gateway(args) => args.handle(rt),
        Command::Pipe(args) => args.handle(rt),
    };

    // handle an error
    match result {
        Ok(()) => (),
        Err(error) => cfg_select! {
            feature = "tracing" => {{
                ::tracing::error!("{error}");
                ::std::process::exit(101)
            }},
            _ => panic!("{error}"),
        },
    }
}
