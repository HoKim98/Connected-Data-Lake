//! Local memory-interconnect bandwidth meter (the intra-node fabric of the
//! performance spec). Writes per-trial CSV, so the number is traceable and
//! carries n >= 30 trials into the statistical suite. Two operations run over
//! a buffer far larger than L3, so they stream DRAM: `memcpy` (copy bandwidth)
//! and `read` (streaming read, 64 B stride).
//!
//!   exp-localbw [trials] [--output PATH]   # default 40 trials; CSV:
//! trial,op,seconds,bytes
use std::{
    hint::black_box,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
    time::Instant,
};

use clap::Parser;
use wasm_direct_example_cxl_experiments::{execute, output};

/// Streams `memcpy` and cacheline reads over a buffer far larger than L3.
#[derive(Parser)]
#[command(about = "Measure local memory bandwidth per trial as CSV")]
struct Arguments {
    /// Measured trials.
    #[arg(default_value_t = 40)]
    trials: usize,
    /// File the CSV appends to.
    #[arg(long, default_value = "/dev/stdout")]
    output: PathBuf,
}

fn main() -> ExitCode {
    let Arguments {
        trials,
        output: path,
    } = Arguments::parse();
    execute(|| measure(trials, &mut output(&path)?))
}

/// Writes `trials` copy and read trials as CSV rows to `csv`.
fn measure(trials: usize, csv: &mut impl Write) -> io::Result<()> {
    // 256 MiB, far above L3.
    let n: usize = 256 << 20;
    let mut src = vec![1u8; n];
    let mut dst = vec![0u8; n];
    // Fault in and warm both buffers.
    for i in (0..n).step_by(4096) {
        src[i] = i.to_le_bytes()[0];
        dst[i] = 0;
    }
    writeln!(csv, "trial,op,seconds,bytes")?;
    // Warm-up passes, outside the CSV.
    for _ in 0..3 {
        dst.copy_from_slice(&src);
        black_box(dst[0]);
    }
    for t in 1..=trials {
        // memcpy bandwidth
        let a = Instant::now();
        dst.copy_from_slice(&src);
        black_box(dst[usize::from(src[0]) & (n - 1)]);
        let s = a.elapsed().as_secs_f64();
        writeln!(csv, "{t},memcpy,{s:.9},{n}")?;
        // Streaming read bandwidth: one byte per cacheline.
        let a = Instant::now();
        let acc = src
            .iter()
            .step_by(64)
            .fold(0u64, |acc, &byte| acc.wrapping_add(u64::from(byte)));
        black_box(acc);
        let s = a.elapsed().as_secs_f64();
        // The effective bytes streamed are the full region (one line touched
        // per 64 B).
        writeln!(csv, "{t},read,{s:.9},{n}")?;
    }
    Ok(())
}
