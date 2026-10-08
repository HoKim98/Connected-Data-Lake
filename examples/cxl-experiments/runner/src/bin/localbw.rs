//! Local memory-interconnect bandwidth meter (the intra-node "fabric" for
//! Axis 1 of the performance spec). Emits per-trial CSV so the number is
//! TRACEABLE and passes statistical testing (n >= 30). Two ops over a buffer
//! far larger than L3 so it streams DRAM: `memcpy` (copy bandwidth) and `read`
//! (streaming read, 64 B stride).
//!
//!   exp-localbw [trials]        # default 40; prints CSV:
//! trial,op,seconds,bytes
//!
//! Build via the workspace production profile (release + fat LTO), like the
//! other exp-* bins. Driver: hack/cxl-experiments/scripts/measure_localbw.sh ->
//! raw/membw_localbw.csv.
use std::{hint::black_box, time::Instant};

fn main() {
    let trials: usize = wasm_direct_example_base::arguments()
        .into_iter()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(40);
    let n: usize = 256 << 20; // 256 MiB >> L3
    let mut src = vec![1u8; n];
    let mut dst = vec![0u8; n];
    // fault in / warm
    for i in (0..n).step_by(4096) {
        src[i] = (i & 0xff) as u8;
        dst[i] = 0;
    }
    println!("trial,op,seconds,bytes");
    // a couple of warm-up passes (discarded)
    for _ in 0..3 {
        dst.copy_from_slice(&src);
        black_box(dst[0]);
    }
    for t in 1..=trials {
        // memcpy bandwidth
        let a = Instant::now();
        dst.copy_from_slice(&src);
        black_box(dst[(src[0] as usize) & (n - 1)]);
        let s = a.elapsed().as_secs_f64();
        println!("{t},memcpy,{s:.9},{n}");
        // streaming read bandwidth (touch one byte per cacheline)
        let a = Instant::now();
        let mut acc: u64 = 0;
        let mut i = 0;
        while i < n {
            acc = acc.wrapping_add(u64::from(src[i]));
            i += 64;
        }
        black_box(acc);
        let s = a.elapsed().as_secs_f64();
        // effective bytes streamed = full region (one line touched per 64 B)
        println!("{t},read,{s:.9},{n}");
    }
}
