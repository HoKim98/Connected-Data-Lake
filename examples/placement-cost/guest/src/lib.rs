#![feature(type_alias_impl_trait)]
#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;
use wasm_direct_core as _;
pub mod engine;

#[cfg(feature = "std")]
#[path = "transport.rs"]
mod transport;

/// Native wasm-direct lane: executes the complete source/replica/query/return
/// path over actual TCP sockets. Other lanes need a guest transport adapter.
#[cfg(feature = "std")]
#[wasm_direct_core::export(namespace = "placement", name = "join-update")]
pub async fn join_update() -> wasm_direct_core::result::Result<()> {
    transport::run_from_environment().map_err(|_| {
        wasm_direct_core::error::Error::InvalidData(format_args!(
            "placement-cost run failed; inspect stderr"
        ))
    })
}

#[cfg(feature = "std")]
#[path = "durable.rs"]
mod durable;
#[cfg(feature = "std")]
#[path = "durable_bench.rs"]
mod durable_bench;
#[cfg(feature = "std")]
#[path = "service.rs"]
mod service;
#[cfg(feature = "std")]
#[wasm_direct_core::export(
    namespace = "placement",
    name = "durable-join-update"
)]
pub async fn durable_join_update() -> wasm_direct_core::result::Result<()> {
    durable_bench::run_from_environment().map_err(|_| {
        wasm_direct_core::error::Error::InvalidData(format_args!(
            "durable placement run failed; inspect raw status and stderr"
        ))
    })
}

#[cfg(feature = "std")]
#[path = "spill.rs"]
mod spill;
#[cfg(feature = "std")]
#[path = "spill_bench.rs"]
mod spill_bench;
#[cfg(feature = "std")]
#[wasm_direct_core::export(namespace = "placement", name = "spill-join")]
pub async fn spill_join() -> wasm_direct_core::result::Result<()> {
    spill_bench::run_from_environment().map_err(|e| {
        eprintln!("spill join: {e}");
        wasm_direct_core::error::Error::InvalidData(format_args!(
            "spill run failed; inspect preserved result and stderr"
        ))
    })
}

#[cfg(feature = "std")]
#[path = "disk_bench.rs"]
mod disk_bench;
#[cfg(feature = "std")]
#[path = "disk_service.rs"]
mod disk_service;
#[cfg(feature = "std")]
#[path = "disk_store.rs"]
mod disk_store;
#[cfg(feature = "std")]
#[path = "snapshot_stream.rs"]
mod snapshot_stream;
#[cfg(feature = "std")]
#[wasm_direct_core::export(namespace = "placement", name = "disk-join-update")]
pub async fn disk_join_update() -> wasm_direct_core::result::Result<()> {
    disk_bench::run_from_environment().map_err(|e| {
        eprintln!("disk join update: {e}");
        wasm_direct_core::error::Error::InvalidData(format_args!(
            "disk measurement failed; inspect preserved raw output"
        ))
    })
}
