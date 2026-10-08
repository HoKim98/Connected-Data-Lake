//! Read-only discovery and availability observation for polylogy.
//!
//! The crate walks `/sys/devices/pci*`, the PCI configuration spaces, the
//! NUMA, CPU, memory-tier and CXL trees, the network, InfiniBand and module
//! state, and turns them into a [`polylogy_graph::Graph`] fragment keyed by
//! discovered identity. [`status`] reports every function `Free`, `Held`,
//! `Faulted` or `Degraded`. With the `snmp` feature, [`snmp`] crawls every
//! SNMP agent in scope over the core's UDP operations and joins switches,
//! cables and forwarding tables into the graph.
//!
//! [`kube`] reads every Kubernetes context the config names through
//! `kubectl` get and list calls, and [`route`] traces the network path from
//! this machine to every cluster endpoint and node.
//!
//! Every read goes through the host operations of `wasm-direct-core`
//! (`fs`, `fs_stream`, `pipe`, `process`, `socket`, `clock`, `time`); the
//! same source builds for PolyASM guests and, with `std`, for the host.
#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod config;
mod consts;
pub mod discover;
pub mod fragment;
pub mod kernel;
pub mod kube;
pub mod net;
pub mod pci;
pub mod route;
#[cfg(feature = "snmp")]
pub mod snmp;
pub mod status;
pub mod sysfs;
pub mod system;
pub mod tool;
#[cfg(feature = "works")]
mod works;

pub use self::{
    discover::{Observation, observe},
    status::{Status, status},
};
