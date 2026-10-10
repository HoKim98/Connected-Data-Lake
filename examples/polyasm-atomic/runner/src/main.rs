//! The atomic counter guest running on native Rust inputs.

use std::sync::atomic::AtomicU64;

use clap::Parser;

/// Command-line arguments of the atomic counter runner.
#[derive(Parser)]
struct Args {
    /// Starting value of the counter.
    #[arg(default_value_t = 0, env = "EXAMPLE_COUNTER")]
    initial: u64,

    /// Log level and export of every event the runner records.
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// Adds one to the counter and reports the value the addition reads.
fn main() {
    let args = Args::parse();

    // Print every event to the terminal
    ::wasm_direct_core::edma::EDMABuilder::observe(args.runtime.edma.openark);

    let counter = AtomicU64::new(args.initial);
    let read = ::wasm_direct_example_polyasm_atomic_guest::increment(&counter);
    ::wasm_direct_core::tracing::info!(read, "the counter rises by one");
}
