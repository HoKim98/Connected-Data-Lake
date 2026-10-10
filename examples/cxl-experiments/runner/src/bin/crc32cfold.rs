//! Standalone CRC32C folder: the hardware-accelerated integrity counterpart
//! to exp-fnvfold. It folds through the x86-64 SSE4.2 `crc32` instruction on
//! a CPU that runs it, so the fold ceiling reflects a realistic hardware
//! checksum next to the single-thread byte-wise FNV.
use std::{io, path::PathBuf, process::ExitCode};

use clap::Parser;
use wasm_direct_example_cxl_experiments::{Fold, emit, execute, low_word};

/// Folds standard input with CRC32C.
#[derive(Parser)]
#[command(about = "Fold standard input with hardware CRC32C")]
struct Arguments {
    /// File the checksum appends to; the log when unset.
    #[arg(long)]
    output: Option<PathBuf>,

    /// The log level and export of every event the tool records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

fn main() -> ExitCode {
    let Arguments {
        output: path,
        #[cfg(feature = "tracing")]
        runtime,
    } = Arguments::parse();
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);
    execute(|| {
        let state = Fold::Crc32c.read(io::stdin().lock())?;
        emit(path.as_deref(), format_args!("{:08x}", !low_word(state)))
    })
}
