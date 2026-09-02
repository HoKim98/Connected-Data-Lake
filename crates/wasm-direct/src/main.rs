#![feature(decl_macro)]
#![feature(option_get_or_try_insert_with)]

#[cfg(feature = "bench")]
mod bench;
mod build;
#[cfg(feature = "bench-http")]
mod bench_http;
mod build;
mod gateway;
mod guest;
mod pipe;
mod run;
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
    #[cfg(feature = "bench")]
    Bench(self::bench::Builder),
    #[cfg(feature = "bench-http")]
    BenchHttp(self::bench_http::Builder),
    Build(self::build::Builder),
    Gateway(self::gateway::Builder),
    Pipe(self::pipe::Builder),
    Run(self::run::Builder),
}

fn main() {
    // parse command-line arguments
    let Args { command, rt } = Args::parse();

    // handle the selected command
    let result = match command {
        #[cfg(feature = "bench")]
        Command::Bench(args) => args.handle(rt),
        #[cfg(feature = "bench-http")]
        Command::BenchHttp(args) => args.handle(rt),
        Command::Build(args) => args.handle(rt),
        Command::Gateway(args) => args.handle(rt),
        Command::Pipe(args) => args.handle(rt),
        Command::Run(args) => args.handle(rt),
    };

    // handle an error
    match result {
        Ok(()) => (),
        Err(error) => report(&error),
    }
}

/// Answers one failed command on the stream a caller always reads.
///
/// A tracing event alone reaches whoever installed a subscriber and admitted
/// this level, so a run under no subscriber, or under a filter that declines
/// `error`, exits with a bare status and states nothing. A build driver reads
/// that as a silent failure and has to guess. Standard error is the one stream
/// every caller of this program captures, so the text goes there first
/// and the tracing event stays for whoever collects structured records.
fn report(error: &impl ::std::fmt::Display) -> ! {
    cfg_select! {
        feature = "tracing" => {
                ::tracing::error!("{error}");
        }
        _ => {
            eprintln!("wasm-direct: {error}");
        }
    }
                ::std::process::exit(101)
}
