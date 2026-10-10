//! Runs one CNV1 request and reports its status and size.

use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use wasm_direct_example_web_converged_nvme_websocket::{
    Namespace, protocol::*,
};

/// The CNV1 request the client sends.
#[derive(Copy, Clone, ValueEnum)]
enum Operation {
    /// Reads blocks.
    Read,
    /// Writes the input file.
    Write,
    /// Flushes the namespace.
    Flush,
}

/// Command-line arguments of the CNV1 client.
#[derive(Parser)]
#[command(about = "Run one CNV1 request against a backend")]
struct Args {
    /// Address of the CNV1 backend.
    address: String,
    /// Request the client sends.
    operation: Operation,
    /// Namespace identifier.
    #[arg(default_value_t = 1)]
    nsid: u32,
    /// First logical block of a read or a write.
    #[arg(default_value_t = 0)]
    lba: u64,
    /// Blocks a read or a write spans.
    #[arg(default_value_t = 1)]
    blocks: u32,
    /// Regular file of at most 1 MiB a write sends.
    #[arg(long)]
    input: Option<PathBuf>,
    /// Logical block size of the namespace in bytes.
    #[arg(long, default_value_t = 4096)]
    block_size: u32,

    /// Log level and export of every event the client records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// Parses the request and runs it.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(args.runtime.edma.openark);

    let (op, lba, blocks) = match args.operation {
        Operation::Read => (READ, args.lba, args.blocks),
        Operation::Write => (WRITE, args.lba, args.blocks),
        Operation::Flush => (FLUSH, 0, 0),
    };
    let data = if op == WRITE {
        let path = args.input.ok_or("a write takes --input")?;
        let m = std::fs::symlink_metadata(&path)?;
        if !m.is_file() || m.len() > u64::try_from(MAX_DATA)? {
            return Err("regular file at most 1 MiB required".into());
        }
        std::fs::read(path)?
    } else {
        vec![]
    };
    let result = Namespace::connect(&args.address, args.nsid, args.block_size)?
        .exchange(op, lba, blocks, &data)?;
    ::wasm_direct_core::tracing::info!(
        bytes = result.len(),
        status = OK,
        "the request completed"
    );
    Ok(())
}
