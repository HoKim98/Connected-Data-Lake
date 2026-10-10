//! Parquet relations projected into one snapshot of the placement-cost
//! engine.
//!
//! [`import`] holds the request: the stored Parquet files of each relation,
//! its key column and its value column. With `works`, the guest publishes
//! `placement/parquet-import`, which reads one request as JSON from standard
//! input, reads every file through wasm-direct-fs, decodes the two projected
//! columns one record batch at a time, writes the relations into one
//! snapshot at sequence zero, stores it under the name the request gives
//! and writes one [`import::Imported`] JSON line to standard output.

#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;

#[cfg(feature = "works")]
mod column;
#[cfg(feature = "works")]
mod consts;
pub mod import;

#[cfg(feature = "works")]
use wasm_direct_core::{export, result::Result};
#[cfg(feature = "works")]
use wasm_direct_example_placement_cost_guest::stdio::{read_input, write_line};

/// `placement/parquet-import`: one import request.
#[cfg(feature = "works")]
#[export(namespace = "placement", name = "parquet-import")]
pub async fn parquet_import() -> Result<()> {
    let request: import::Request =
        ::serde_json::from_slice(&read_input().await?)?;
    let imported = import::import(&request).await?;
    write_line(&::serde_json::to_vec(&imported)?).await
}
