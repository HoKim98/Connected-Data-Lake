//! Standalone hardware-accelerated CRC32C folder — the "cheaper/HW-accelerated
//! integrity function" counterpart to exp-fnvfold. Uses the x86-64 SSE4.2 CRC32
//! instruction (`_mm_crc32_u64`) so the fold ceiling reflects a realistic
//! hardware checksum rather than a single-thread byte-wise FNV. Standalone,
//! std+core::arch only, no deps (matches the harness convention).
use std::io::Read;

#[cfg(target_arch = "x86_64")]
#[inline]
fn crc32c(mut crc: u32, bytes: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};
    // SAFETY: SSE4.2 is checked at runtime below; on this host it is present.
    unsafe {
        let mut c = u64::from(crc);
        let mut chunks = bytes.chunks_exact(8);
        for w in &mut chunks {
            let v = u64::from_le_bytes(w.try_into().unwrap());
            c = _mm_crc32_u64(c, v);
        }
        crc = c as u32;
        for &b in chunks.remainder() {
            crc = _mm_crc32_u8(crc, b);
        }
    }
    crc
}

#[cfg(not(target_arch = "x86_64"))]
fn crc32c(crc: u32, _bytes: &[u8]) -> u32 {
    crc
}

fn main() {
    #[cfg(target_arch = "x86_64")]
    assert!(
        ::std::is_x86_feature_detected!("sse4.2"),
        "SSE4.2 (hardware CRC32C) required"
    );
    let mut crc: u32 = 0xffff_ffff;
    let mut buf = vec![0u8; 1 << 20];
    let mut stdin = ::std::io::stdin().lock();
    loop {
        let n = stdin.read(&mut buf).expect("read");
        if n == 0 {
            break;
        }
        crc = crc32c(crc, &buf[..n]);
    }
    println!("{:08x}", !crc);
}
