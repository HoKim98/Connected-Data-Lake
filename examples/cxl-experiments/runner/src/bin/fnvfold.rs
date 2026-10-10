//! Standalone FNV-1a folder: the fair integrity baseline and the fold-cost
//! ceiling. It folds with the transport's scalar FNV-1a loop, so the per-byte
//! fold cost matches the transport's.
use std::{io, path::PathBuf, process::ExitCode};

use clap::Parser;
use wasm_direct_example_cxl_experiments::{Fold, emit, execute};

/// Folds standard input with FNV-1a.
#[derive(Parser)]
#[command(about = "Fold standard input with FNV-1a")]
struct Arguments {
    /// File the fold appends to; the log when unset.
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
        let fold = Fold::Fnv.read(io::stdin().lock())?;
        emit(path.as_deref(), format_args!("{fold:016x}"))
    })
}
