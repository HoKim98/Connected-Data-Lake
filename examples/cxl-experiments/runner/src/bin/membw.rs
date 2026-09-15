//! Memory-bandwidth competitor for the contention experiment (P-BW).
//! Repeatedly memcpy a buffer far larger than L3 so it streams DRAM,
//! saturating memory bandwidth on its core without doing useful I/O. Runs
//! until SIGTERM/SIGKILL.
//! Build: rustc -C opt-level=3 -C lto=fat -C codegen-units=1 membw.rs -o <out>
fn main() {
    // 256 MiB src/dst (>> L3) so copies miss cache and hit DRAM.
    let n = 256usize << 20;
    let mut src = vec![1u8; n];
    let mut dst = vec![0u8; n];
    // touch to fault in
    for i in (0..n).step_by(4096) {
        src[i] = (i & 0xff) as u8;
    }
    loop {
        dst.copy_from_slice(&src);
        // prevent the optimizer from eliding the copy
        ::std::hint::black_box(dst[(src[0] as usize) & (n - 1)]);
        ::std::mem::swap(&mut src, &mut dst);
    }
}
