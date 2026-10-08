//! Runs the XDP packet filter guest with native Rust inputs.

use std::io::Write;

use clap::Parser;

/// Command-line arguments of the XDP packet filter runner.
#[derive(Parser)]
struct Args {
    /// Ethernet frame file; an IPv4 header stands in when it is absent.
    #[arg(env = "EXAMPLE_ETHERNET_FRAME")]
    frame: Option<std::path::PathBuf>,
}

/// Filters the frame and writes the verdict to stdout.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = match Args::parse().frame {
        Some(path) => std::fs::read(path)?,
        None => {
            let mut frame = vec![0; 14];
            frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
            frame
        }
    };
    writeln!(
        std::io::stdout(),
        "{:?}",
        wasm_direct_example_polyasm_xdp_guest::filter(&bytes)
    )?;
    Ok(())
}
