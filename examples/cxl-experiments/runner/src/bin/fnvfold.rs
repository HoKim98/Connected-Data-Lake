//! Standalone FNV-1a folder used as the fair "integrity-verifying" baseline and
//! the fold-cost ceiling for V5. Uses the EXACT scalar fnv1a loop from
//! epipe_cxl.rs so the per-byte verification cost matches the transport's.
//! Build: rustc -C opt-level=3 fnvfold.rs -o <out>   (matches the release
//! profile)
use std::io::Read;

#[inline]
fn fnv1a(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn main() {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a 64-bit offset basis
    let mut buf = vec![0u8; 1 << 20];
    let mut stdin = ::std::io::stdin().lock();
    loop {
        let n = stdin.read(&mut buf).expect("read");
        if n == 0 {
            break;
        }
        h = fnv1a(h, &buf[..n]);
    }
    // print so the fold cannot be optimized away
    println!("{h:016x}");
}
