//! Memory-bandwidth competitor for the contention experiment (P-BW).
//! Repeatedly copies a buffer far larger than L3 so it streams DRAM,
//! saturating memory bandwidth on its core with zero useful I/O. Runs until
//! SIGTERM or SIGKILL.
use std::{hint::black_box, mem};

use clap::Parser;

/// Streams copies until a signal ends the process.
#[derive(Parser)]
#[command(about = "Saturate memory bandwidth until terminated")]
struct Arguments {}

fn main() {
    let Arguments {} = Arguments::parse();
    // 256 MiB source and destination (far above L3), so copies hit DRAM.
    let n = 256usize << 20;
    let mut src = vec![1u8; n];
    let mut dst = vec![0u8; n];
    // Touch every page to fault it in.
    for (i, byte) in src.iter_mut().enumerate().step_by(4096) {
        *byte = i.to_le_bytes()[0];
    }
    loop {
        dst.copy_from_slice(&src);
        // The data-dependent read keeps the copy alive.
        black_box(dst[usize::from(src[0]) & (n - 1)]);
        mem::swap(&mut src, &mut dst);
    }
}
