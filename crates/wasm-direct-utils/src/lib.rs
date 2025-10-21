#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod clap;
#[cfg(feature = "file")]
pub mod file;

#[cfg(not(target_arch = "wasm32"))]
#[cfg(target_pointer_width = "64")]
#[inline]
pub const fn dma_len(len: usize) -> u64 {
    len as u64
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(target_pointer_width = "64")]
#[inline]
pub const fn host_len(len: u64) -> usize {
    len as usize
}
