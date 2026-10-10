//! Writes the inputs of the academic kernels.
//!
//! The inputs are the guest's own compile-time tables, so another
//! implementation of the same kernel reads exactly the bytes every lane
//! reads.

use std::{fs, io, path::PathBuf};

use clap::Args;
use wasm_direct_example_polyasm_bench_guest::consts::{
    CRC_INPUT, CRC_SHORT, DOT_LEFT, DOT_RIGHT, GATHER_INDICES, GATHER_VALUES,
};

use crate::{
    consts::{
        CRC_FILE, CRC_SHORT_FILE, DOT_LEFT_FILE, DOT_RIGHT_FILE,
        GATHER_INDICES_FILE, GATHER_VALUES_FILE, KERNEL_DATA, OUTPUT,
    },
    output::Facts,
};

/// Write the inputs of the academic kernels
#[derive(Debug, Args)]
pub(crate) struct KernelDataArgs {
    /// Where the input files are written
    #[arg(long, value_name = "DIR", default_value = KERNEL_DATA)]
    directory: PathBuf,

    /// Where the input sizes are written
    #[arg(long, value_name = "PATH", default_value = OUTPUT)]
    output: PathBuf,
}

/// Writes every input file and reports its size.
pub(crate) fn kernel_data(args: &KernelDataArgs) -> io::Result<()> {
    let mut facts = Facts::open(&args.output)?;
    fs::create_dir_all(&args.directory)?;
    let inputs: [(&str, Vec<u8>); 6] = [
        (CRC_SHORT_FILE, CRC_INPUT[..CRC_SHORT].to_vec()),
        (CRC_FILE, CRC_INPUT.to_vec()),
        (
            DOT_LEFT_FILE,
            DOT_LEFT
                .iter()
                .flat_map(|value| value.to_le_bytes())
                .collect(),
        ),
        (
            DOT_RIGHT_FILE,
            DOT_RIGHT
                .iter()
                .flat_map(|value| value.to_le_bytes())
                .collect(),
        ),
        (
            GATHER_VALUES_FILE,
            GATHER_VALUES
                .iter()
                .flat_map(|value| value.to_le_bytes())
                .collect(),
        ),
        (
            GATHER_INDICES_FILE,
            GATHER_INDICES
                .iter()
                .flat_map(|value| value.to_le_bytes())
                .collect(),
        ),
    ];
    for (name, bytes) in inputs {
        fs::write(args.directory.join(name), &bytes)?;
        facts.say("input", format_args!("{name}\t{}", bytes.len()))?;
    }
    Ok(())
}
