//! Runs the atomic counter guest with native Rust inputs.

use std::io::Write;

use clap::Parser;

/// Command-line arguments of the atomic counter runner.
#[derive(Parser)]
struct Args {
    /// Value the counter holds before the increment.
    #[arg(default_value_t = 0, env = "EXAMPLE_COUNTER")]
    initial: u64,
}

/// Increments the counter once and writes its previous value to stdout.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let counter = std::sync::atomic::AtomicU64::new(Args::parse().initial);
    writeln!(
        std::io::stdout(),
        "{}",
        wasm_direct_example_polyasm_atomic_guest::increment(&counter)
    )?;
    Ok(())
}
