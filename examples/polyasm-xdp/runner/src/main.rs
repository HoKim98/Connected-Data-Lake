//! The XDP packet filter guest running on native Rust inputs.

use clap::Parser;
use wasm_direct_example_polyasm_xdp_guest::consts::{
    ETHERNET_HEADER, ETHERTYPE_IPV4,
};

/// Command-line arguments of the XDP packet filter runner.
#[derive(Parser)]
struct Args {
    /// Ethernet frame file; an IPv4 header stands in when it is absent.
    #[arg(env = "EXAMPLE_ETHERNET_FRAME")]
    frame: Option<std::path::PathBuf>,

    /// Log level and export of every event the runner records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// Filters the frame and reports the verdict.
fn main() -> std::io::Result<()> {
    let args = Args::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(args.runtime.edma.openark);

    let bytes = match args.frame {
        Some(path) => std::fs::read(path)?,
        None => {
            let mut frame = vec![0; ETHERNET_HEADER];
            frame[ETHERNET_HEADER - 2..]
                .copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
            frame
        }
    };
    let action = ::wasm_direct_example_polyasm_xdp_guest::filter(&bytes);
    ::wasm_direct_core::tracing::info!(?action, "the filter decided");
    Ok(())
}
