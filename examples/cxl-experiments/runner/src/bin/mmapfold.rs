//! Zero-copy delivery proxy: mmap a file and fold FNV-1a OVER THE MAPPING IN
//! PLACE (no read() copy into a user buffer). This faithfully models the CXL
//! transport's consumer, which V1 proved performs 0 boundary copies (reads the
//! shared slot in place). Compare against fnvfold.rs (read() + fold = the
//! copy-based delivery). Same fnv1a, so the checksum is identical; the only
//! difference is the delivery copy. Build: rustc -C opt-level=3 -C lto=fat
//! -C codegen-units=1 mmapfold.rs -o <out>
use std::{
    fs::File,
    os::{raw::c_void, unix::io::AsRawFd},
};

extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        off: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
}
const PROT_READ: i32 = 1;
const MAP_PRIVATE: i32 = 2;
const MAP_FAILED: isize = -1;

#[inline]
fn fnv1a(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn main() {
    let path = wasm_direct_example_base::arguments()
        .into_iter()
        .nth(1)
        .expect("usage: mmapfold <file>");
    let f = File::open(&path).expect("open");
    let len = f.metadata().expect("stat").len() as usize;
    let p = unsafe {
        mmap(
            ::std::ptr::null_mut(),
            len,
            PROT_READ,
            MAP_PRIVATE,
            f.as_raw_fd(),
            0,
        )
    };
    assert!(p as isize != MAP_FAILED, "mmap failed");
    let slice = unsafe { ::std::slice::from_raw_parts(p as *const u8, len) };
    let h = fnv1a(0xcbf2_9ce4_8422_2325, slice); // read in place: 0 boundary copies
    unsafe { munmap(p, len) };
    println!("{h:016x}");
}
