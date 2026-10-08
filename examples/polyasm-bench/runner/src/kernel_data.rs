//! Writes the academic kernels' inputs and the answers the kernels compute
//! over them.
//!
//! The inputs are the guest's own compile-time constants and the answers are
//! the guest's own kernels run here, so another implementation of the same
//! kernel reads exactly the bytes every lane reads and answers against the
//! same numbers.

use std::{fs, io, path::PathBuf};

use clap::Args;
use wasm_direct_example_polyasm_bench_guest::{
    consts::{
        CRC_INPUT, CRC_SHORT, DOT_LEFT, DOT_RIGHT, GATHER_INDICES,
        GATHER_VALUES,
    },
    kernels,
};

use crate::{
    consts::{
        CRC_FILE, CRC_SHORT_FILE, DOT_LEFT_FILE, DOT_RIGHT_FILE,
        GATHER_INDICES_FILE, GATHER_VALUES_FILE, KERNEL_DATA, OUTPUT,
    },
    output::Facts,
};

/// Write the academic kernels' inputs and answers
#[derive(Debug, Args)]
pub(crate) struct KernelDataArgs {
    /// Where the input files are written
    #[arg(long, value_name = "DIR", default_value = KERNEL_DATA)]
    directory: PathBuf,

    /// Where the input sizes and the answers are written
    #[arg(long, value_name = "PATH", default_value = OUTPUT)]
    output: PathBuf,
}

/// Writes every input file and reports its size, then every answer.
pub(crate) fn kernel_data(args: &KernelDataArgs) -> io::Result<()> {
    let mut facts = Facts::open(&args.output)?;
    fs::create_dir_all(&args.directory)?;

    let inputs = [
        (CRC_SHORT_FILE, CRC_INPUT[..CRC_SHORT].to_vec()),
        (CRC_FILE, CRC_INPUT.to_vec()),
        (
            DOT_LEFT_FILE,
            DOT_LEFT.iter().flat_map(|v| v.to_le_bytes()).collect(),
        ),
        (
            DOT_RIGHT_FILE,
            DOT_RIGHT.iter().flat_map(|v| v.to_le_bytes()).collect(),
        ),
        (
            GATHER_VALUES_FILE,
            GATHER_VALUES.iter().flat_map(|v| v.to_le_bytes()).collect(),
        ),
        (
            GATHER_INDICES_FILE,
            GATHER_INDICES
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect(),
        ),
    ];
    for (name, bytes) in inputs {
        fs::write(args.directory.join(name), &bytes)?;
        facts.say("input", format_args!("{name}\t{}", bytes.len()))?;
    }

    let short = kernels::crc32(&CRC_INPUT[..CRC_SHORT]);
    facts.say("answer", format_args!("crc-32-256\t{short}"))?;
    let whole = kernels::crc32(&CRC_INPUT);
    facts.say("answer", format_args!("crc-32-65536\t{whole}"))?;
    let dot = kernels::dot(&DOT_LEFT, &DOT_RIGHT);
    facts.say("answer", format_args!("dot-f-64-4096\t{dot}"))?;
    let gathered = kernels::gather(&GATHER_VALUES, &GATHER_INDICES);
    facts.say("answer", format_args!("gather-u-32-4096\t{gathered}"))
}
