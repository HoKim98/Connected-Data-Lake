#![feature(type_alias_impl_trait)]
#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;
use wasm_direct_core as _;
#[cfg(feature = "std")]
#[path = "../../../placement-cost/guest/src/disk_service.rs"]
mod disk_service;
#[cfg(feature = "std")]
#[path = "../../../placement-cost/guest/src/disk_store.rs"]
mod disk_store;
#[cfg(feature = "std")]
#[path = "../../../placement-cost/guest/src/durable.rs"]
mod durable;
#[cfg(feature = "std")]
#[path = "../../../placement-cost/guest/src/engine.rs"]
mod engine;
#[cfg(feature = "std")]
mod experiment;
#[cfg(feature = "std")]
#[path = "../../../placement-cost/guest/src/service.rs"]
mod service;
#[cfg(feature = "std")]
#[path = "../../../placement-cost/guest/src/snapshot_stream.rs"]
mod snapshot_stream;
#[cfg(feature = "std")]
#[path = "../../../placement-cost/guest/src/spill.rs"]
mod spill;
#[cfg(feature = "std")]
#[wasm_direct_core::export(namespace = "placement", name = "online")]
pub async fn online() -> wasm_direct_core::result::Result<()> {
    experiment::run().map_err(|e| {
        eprintln!("placement online failed: {e}");
        wasm_direct_core::error::Error::InvalidData(format_args!(
            "inspect preserved experiment output"
        ))
    })
}
