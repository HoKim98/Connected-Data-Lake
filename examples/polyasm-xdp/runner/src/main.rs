//! The packet filter guest running on native Rust inputs.

use std::{fs, path::PathBuf, process::ExitCode};

use clap::Parser;
use wasm_direct_example_polyasm_xdp_guest::consts::{
    ETHERNET_HEADER, ETHERTYPE_IPV4,
};

/// Command-line arguments of the packet filter runner.
#[derive(Parser)]
struct Args {
    /// Ethernet frame file; an IPv4 header stands in when it is absent.
    #[arg(env = "EXAMPLE_ETHERNET_FRAME")]
    frame: Option<PathBuf>,

    /// Log level and export of every event the runner records.
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// Filters the frame and reports the verdict.
fn main() -> ExitCode {
    let args = Args::parse();

    // Print every event to the terminal
    ::wasm_direct_core::edma::EDMABuilder::observe(args.runtime.edma.openark);

    let bytes = match args.frame {
        Some(path) => match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                ::wasm_direct_core::tracing::error!(
                    %error,
                    path = %path.display(),
                    "the frame file read stopped"
                );
                return ExitCode::FAILURE;
            }
        },
        None => {
            let mut frame = vec![0; ETHERNET_HEADER];
            frame[ETHERNET_HEADER - 2..]
                .copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
            frame
        }
    };
    let action = ::wasm_direct_example_polyasm_xdp_guest::filter(&bytes);
    ::wasm_direct_core::tracing::info!(?action, "the filter decided");
    ExitCode::SUCCESS
}
