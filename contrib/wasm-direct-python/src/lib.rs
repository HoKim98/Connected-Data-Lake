//! The RustPython interpreter as a PolyASM guest of wasm-direct.
//!
//! The work `python/run` ([`works::run`]) reads one JSON request line from
//! standard input, installs a [`rustpython_std::host::Host`] over the eDMA
//! rings of `wasm-direct-core` and one `wasm-direct-fs` store, and runs the
//! request's `argv[0]` as `__main__`. The bytes after the request line are the
//! program's standard input.
//!
//! - Python path `/a/b` names store name `a/b`; a file is one stored object,
//!   held in guest memory while open and written back on `fsync` and close.
//! - Standard streams are the pipes 0, 1 and 2; sockets ride the eDMA socket
//!   ring; clocks, sleeps and entropy ride the clock and time rings.
//! - Every eDMA call completes inside [`wasm_direct_core::future::block_on`],
//!   which the blocking eDMA kind (`wasm-direct --edma-kind blocking`) serves.
#![cfg_attr(target_abi = "polyasm", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use wasm_direct_core as _;

#[cfg(target_abi = "polyasm")]
mod consts;
#[cfg(target_abi = "polyasm")]
mod host;
#[cfg(target_abi = "polyasm")]
mod tree;
#[cfg(target_abi = "polyasm")]
pub mod works;
