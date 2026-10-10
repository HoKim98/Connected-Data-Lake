//! The cost of where one join runs over two changing relations.
//!
//! Two keyed relations, left and right, change through committed deltas, and
//! one query joins them after every change. [`engine`] holds the relations,
//! the deltas and the join, [`snapshot`] their byte encoding, [`link`] the
//! frame around every carried payload, and [`workload`] the generated
//! relations and the mutation cycles. [`measure`] runs the cycles and times
//! three movements of each one: the whole state to a fresh copy, the delta to
//! a copy kept current, and the joined rows back from the data. [`medium`]
//! carries every payload in memory or through wasm-direct-fs files.
//!
//! The library builds on every target with `core` and `alloc`. With `clap`,
//! [`medium::Medium`] and [`workload::Mutations`] parse as command-line
//! values; with `stdio`, [`stdio`] reads standard input and writes standard
//! output; with `works`, [`files`] reaches wasm-direct-fs and [`work`]
//! publishes the measurement as `placement/join-update`.

#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;
#[cfg(feature = "clap")]
extern crate std;

mod consts;
pub mod engine;
#[cfg(feature = "works")]
pub mod files;
pub mod link;
pub mod measure;
pub mod medium;
pub mod snapshot;
#[cfg(feature = "stdio")]
pub mod stdio;
#[cfg(feature = "works")]
pub mod work;
pub mod workload;
