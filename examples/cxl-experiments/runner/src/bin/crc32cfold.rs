//! Standalone CRC32C folder: the hardware-accelerated integrity counterpart
//! to exp-fnvfold. It folds through the x86-64 SSE4.2 `crc32` instruction on
//! a CPU that runs it, so the fold ceiling reflects a realistic hardware
//! checksum next to the single-thread byte-wise FNV.
use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

use clap::Parser;
use wasm_direct_example_cxl_experiments::{Fold, execute, low_word, output};

/// Folds standard input with CRC32C.
#[derive(Parser)]
#[command(about = "Fold standard input with hardware CRC32C")]
struct Arguments {
    /// File the checksum appends to.
    #[arg(long, default_value = "/dev/stdout")]
    output: PathBuf,
}

fn main() -> ExitCode {
    let Arguments { output: path } = Arguments::parse();
    execute(|| {
        let state = Fold::Crc32c.read(io::stdin().lock())?;
        writeln!(output(&path)?, "{:08x}", !low_word(state))
    })
}
