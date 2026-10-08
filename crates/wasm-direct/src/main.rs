#![feature(const_trait_impl)]
#![feature(decl_macro)]
#![feature(macro_attr)]
#![feature(option_get_or_try_insert_with)]

#[cfg(feature = "bench")]
mod bench;
#[cfg(feature = "bench-http")]
mod bench_http;
mod build;
mod consts;
mod deploy;
mod gateway;
mod guest;
#[cfg(feature = "machine-targets")]
mod machine;
mod pipe;
mod run;
mod watcher;

use clap::{Parser, Subcommand};
use wasm_direct_core::RuntimeBuilder;
use wasm_direct_fs::store::StoreBuilder;

/// A High-Performance WebAssembly-compatible computing runtime
#[derive(Debug, Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,

    #[command(flatten)]
    rt: RuntimeBuilder,

    #[command(flatten)]
    store: StoreBuilder,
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
    let Args { command, rt, store } = Args::parse();
    store.build();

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

/// Records a failed command through the configured tracing subscriber.
fn report(error: &impl ::std::fmt::Display) -> ! {
    #[cfg(feature = "tracing")]
    ::tracing::error!("{error}");
    #[cfg(not(feature = "tracing"))]
    let _ = error;
    ::std::process::exit(101)
}
