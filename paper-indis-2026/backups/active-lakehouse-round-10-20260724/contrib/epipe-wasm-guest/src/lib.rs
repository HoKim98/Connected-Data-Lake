#![no_std]

#[link(wasm_import_module = "epipe_host")]
unsafe extern "C" {
    fn submit(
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
pub extern "C" fn consume(
    capability: u64,
    offset: u64,
    size: u64,
    chunk_size: u64,
    ring_capacity: u64,
    pool_min_chunks: u64,
    timeout_ms: u64,
    fold_kind: u64,
) -> u64 {
    unsafe {
        submit(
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
}

#[unsafe(no_mangle)]
pub extern "C" fn complete(fold: u64) -> u64 {
    fold
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
