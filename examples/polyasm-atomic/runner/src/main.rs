//! The atomic counter guest running on native Rust inputs.

use std::sync::atomic::AtomicU64;

use clap::Parser;

/// Command-line arguments of the atomic counter runner.
#[derive(Parser)]
struct Args {
    /// Value the counter holds before the increment.
    #[arg(default_value_t = 0, env = "EXAMPLE_COUNTER")]
    initial: u64,

    /// Log level and export of every event the runner records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// Increments the counter once and reports its previous value.
fn main() {
    let args = Args::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(args.runtime.edma.openark);

    let counter = AtomicU64::new(args.initial);
    let previous =
        ::wasm_direct_example_polyasm_atomic_guest::increment(&counter);
    ::wasm_direct_core::tracing::info!(previous, "the counter rose by one");
}
