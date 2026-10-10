//! The byte checksum guest running on native Rust inputs.

use clap::Parser;

/// Command-line arguments of the byte checksum runner.
#[derive(Parser)]
struct Args {
    /// Text whose bytes the checksum sums.
    #[arg(default_value = "hello-world", env = "EXAMPLE_TEXT")]
    text: String,

    /// Log level and export of every event the runner records.
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// Sums the bytes of the text and reports the checksum.
fn main() {
    let args = Args::parse();

    // Print every event to the terminal
    ::wasm_direct_core::edma::EDMABuilder::observe(args.runtime.edma.openark);

    let checksum = ::wasm_direct_example_polyasm_checksum_guest::checksum(
        args.text.as_bytes(),
    );
    ::wasm_direct_core::tracing::info!(checksum, "the bytes sum up");
}
