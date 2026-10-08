//! Runs the byte checksum guest with native Rust inputs.

use std::io::Write;

use clap::Parser;

/// Command-line arguments of the byte checksum runner.
#[derive(Parser)]
struct Args {
    /// Text whose bytes the checksum sums.
    #[arg(default_value = "hello-world", env = "EXAMPLE_TEXT")]
    text: String,
}

/// Sums the bytes of the text and writes the checksum to stdout.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = Args::parse().text;
    writeln!(
        std::io::stdout(),
        "{}",
        wasm_direct_example_polyasm_checksum_guest::checksum(bytes.as_bytes())
    )?;
    Ok(())
}
