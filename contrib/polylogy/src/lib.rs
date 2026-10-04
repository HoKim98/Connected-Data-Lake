//! polylogy: the works and routes that compose the polylogy libraries.
//!
//! - [`node`]: one node over its configuration: discovery, availability and the
//!   SNMP crawl through polylogy-probe, the cluster graph merged from the peer
//!   gateways, placement through polylogy-graph, and every hardware change
//!   through polylogy-control, forwarded to the peer whose machine a placement
//!   names.
//! - [`api`]: the gateway routes, the node API under `/polylogy/v1` and the
//!   Kubernetes API that polylogy-kube answers.
//! - [`agent`]: the node agent, the kubelet role over the polylogy-kube store.
//! - the works (namespace `polylogy`): `discover`, `status`, `network`,
//!   `graph`, `place`, `lease`, `leases`, `renew`, `release`, `act`, `vm`,
//!   `calibrate`, `launch`, `works`, `stop`, `agent` and `control-plane`.
//!
//! The crate is a wasm-direct guest: it reaches the system through the
//! wasm-direct-core host operations the libraries use, and builds for
//! polyasm targets and for the host from the same source.
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod agent;
pub mod api;
pub mod io;
pub mod node;
pub mod peers;
pub mod settings;
mod works;

pub use polylogy_control::Fault;

/// The result of every polylogy call.
pub type Result<T, E = Fault> = core::result::Result<T, E>;
