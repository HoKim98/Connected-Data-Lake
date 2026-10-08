//! The cost of a placement decision: running a join next to its data, or
//! moving the data next to the join.
//!
//! Two keyed relations change through committed deltas, and one query joins
//! them after every change. The query either runs at the source and returns
//! its rows (offload), or runs at a replica that receives the full snapshot
//! (pull) or the snapshot once and the deltas after it (sync). The memory,
//! durable and disk media keep both ends, so one measurement shows what each
//! placement costs over each medium.
//!
//! [`engine`] holds the join, the transactional deltas and their PCD1
//! encoding, and [`workload`] the generated relations and mutation cycles;
//! both build on every lane, PolyASM included. With `std`, [`files`],
//! [`snapshot`], [`durable`], [`disk_store`], [`spill`], [`link`],
//! [`service`] and [`medium`] carry the stores, the streamed snapshots and
//! the TCP service, [`measure`] the measurement itself, and [`benchmarker`]
//! one work run through `wasm-direct bench`. With `stdio`,
//! [`stdio`] reads standard input and writes standard output through the
//! wasm-direct-core pipes, and with `works`, the works this guest publishes
//! read their requests from standard input.

#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "std")]
pub mod benchmarker;
mod consts;
#[cfg(feature = "std")]
pub mod disk_store;
#[cfg(feature = "std")]
pub mod durable;
pub mod engine;
#[cfg(feature = "std")]
pub mod files;
#[cfg(feature = "std")]
pub mod link;
#[cfg(feature = "std")]
pub mod measure;
#[cfg(feature = "std")]
pub mod medium;
#[cfg(feature = "std")]
pub mod service;
#[cfg(feature = "std")]
pub mod snapshot;
#[cfg(feature = "std")]
pub mod spill;
#[cfg(feature = "stdio")]
pub mod stdio;
#[cfg(feature = "works")]
pub mod work;
pub mod workload;
