#![feature(type_alias_impl_trait)]
#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;
use wasm_direct_core as _;
#[cfg(feature = "std")]
mod admission;
#[cfg(feature = "std")]
#[wasm_direct_core::export(namespace = "retention", name = "admission")]
pub async fn admission() -> wasm_direct_core::result::Result<()> {
    admission::run().map_err(|e| {
        eprintln!("retention admission: {e}");
        wasm_direct_core::error::Error::InvalidData(format_args!(
            "inspect preserved result"
        ))
    })
}
#[cfg(feature = "std")]
mod experiment;
#[cfg(feature = "std")]
#[wasm_direct_core::export(namespace = "retention", name = "batch-stream")]
pub async fn batch_stream() -> wasm_direct_core::result::Result<()> {
    experiment::run().map_err(|e| {
        eprintln!("retention experiment: {e}");
        wasm_direct_core::error::Error::InvalidData(format_args!(
            "inspect preserved result"
        ))
    })
}

#[cfg(feature = "std")]
mod dataset;
#[cfg(feature = "std")]
#[wasm_direct_core::export(namespace = "retention", name = "dataset")]
pub async fn dataset() -> wasm_direct_core::result::Result<()> {
    dataset::run().map_err(|e| {
        eprintln!("retention dataset: {e}");
        wasm_direct_core::error::Error::InvalidData(format_args!(
            "inspect preserved result"
        ))
    })
}
