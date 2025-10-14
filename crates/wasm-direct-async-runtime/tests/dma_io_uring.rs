#![cfg(feature = "io-uring")]
#![cfg(target_os = "linux")]

mod common;

use std::io;

use wasm_direct_async_runtime::dma::{
    DMAFallback, io_uring::IoUringDMA, pool::PoolBuilder, rt::Runtime,
};

use crate::common::rt::block_on_scope_with;

#[test]
fn test_dma_io_uring_zero_sized() {
    block_on_scope_with(move || {
        let capacity = 0;
        let builder = <IoUringDMA as DMAFallback>::builder();
        let result = builder.set_capacity(capacity).build();
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidInput)
    })
}

#[test]
fn test_dma_io_uring_not_pow_of_2_sized() {
    block_on_scope_with(move || {
        let builder = <IoUringDMA as DMAFallback>::builder();
        let dma = builder.build().unwrap();
        let pool = PoolBuilder::default();
        let rt = Runtime::new(dma, pool);

        let future = async move { 24 };
        let output = rt.block_on(future);
        assert_eq!(output, 24);
    })
}

#[test]
fn test_dma_io_uring_max_sized() {
    block_on_scope_with(move || {
        let capacity = u32::MAX;
        let builder = <IoUringDMA as DMAFallback>::builder();
        let result = builder.set_capacity(capacity).build();
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidInput)
    })
}
