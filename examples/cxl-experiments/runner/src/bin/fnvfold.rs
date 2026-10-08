//! Standalone FNV-1a folder: the fair integrity baseline and the fold-cost
//! ceiling. It folds with the transport's scalar FNV-1a loop, so the per-byte
//! fold cost matches the transport's.
use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

use clap::Parser;
use wasm_direct_example_cxl_experiments::{Fold, execute, output};

/// Folds standard input with FNV-1a.
#[derive(Parser)]
#[command(about = "Fold standard input with FNV-1a")]
struct Arguments {
    /// File the fold appends to.
    #[arg(long, default_value = "/dev/stdout")]
    output: PathBuf,
}

fn main() -> ExitCode {
    let Arguments { output: path } = Arguments::parse();
    execute(|| {
        let fold = Fold::Fnv.read(io::stdin().lock())?;
        writeln!(output(&path)?, "{fold:016x}")
    })
}
