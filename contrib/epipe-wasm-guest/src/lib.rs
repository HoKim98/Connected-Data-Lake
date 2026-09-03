// `no_std` and the `#[panic_handler]` below are what this origin wants *on
// wasm*, and they are also what makes it unbuildable anywhere else: a hosted
// `no_std` crate refuses under a profile that unwinds, so
// `cargo check --workspace` stops at `unwinding panics are not supported
// without std` and reads none of this file. Holding the two lang items back on
// a hosted target leaves the wasm artifact identical, since that build takes
// both, and lets an ordinary check type-check the guest.
#![cfg_attr(target_arch = "wasm32", no_std)]

#[cfg(target_arch = "wasm32")]
use core::{hint, panic::PanicInfo};

#[link(wasm_import_module = "epipe_host")]
unsafe extern "C" {
    #[link_name = "submit"]
    safe fn __submit(
        capability: u64,
        offset: u64,
        size: u64,
        chunk_size: u64,
        ring_capacity: u64,
        pool_min_chunks: u64,
        timeout_ms: u64,
        fold_kind: u64,
    ) -> u64;
}

#[unsafe(no_mangle)]
extern "C" fn consume(
    capability: u64,
    offset: u64,
    size: u64,
    chunk_size: u64,
    ring_capacity: u64,
    pool_min_chunks: u64,
    timeout_ms: u64,
    fold_kind: u64,
) -> u64 {
    self::__submit(
        capability,
        offset,
        size,
        chunk_size,
        ring_capacity,
        pool_min_chunks,
        timeout_ms,
        fold_kind,
    )
}

#[unsafe(no_mangle)]
extern "C" fn complete(fold: u64) -> u64 {
    fold
}

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {
        hint::spin_loop()
    }
}
