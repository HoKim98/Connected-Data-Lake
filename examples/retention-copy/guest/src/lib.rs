//! Batch sorting over slices retained from the ePipe buffer pool, measured
//! under each copying policy.

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(feature = "std", feature(type_alias_impl_trait))]

extern crate alloc;

use wasm_direct_core as _;

cfg_select! {
    feature = "std" => {
        mod admission;
        mod consts;
        mod dataset;
        mod experiment;

        /// Measures one heterogeneous admission stream.
        #[::wasm_direct_core::export(
            namespace = "retention",
            name = "admission"
        )]
        pub async fn admission() -> ::wasm_direct_core::result::Result<()> {
            experiment::measure("retention admission", admission::execute).await
        }

        /// Measures one batch stream.
        #[::wasm_direct_core::export(
            namespace = "retention",
            name = "batch-stream"
        )]
        pub async fn batch_stream() -> ::wasm_direct_core::result::Result<()> {
            experiment::measure("retention experiment", experiment::execute)
                .await
        }

        /// Measures one pass over the relational dataset.
        #[::wasm_direct_core::export(namespace = "retention", name = "dataset")]
        pub async fn dataset() -> ::wasm_direct_core::result::Result<()> {
            experiment::measure("retention dataset", dataset::execute).await
        }
    }
    _ => {}
}
