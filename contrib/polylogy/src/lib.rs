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
//! - [`namespace`]: the global topology namespace: [`Namespace::claim`] answers
//!   a [`Demand`] with a [`Claim`] whose drop returns the devices,
//!   [`Namespace::plan`] places the tasks of a work over every class with a
//!   runtime target and [`Namespace::deploy`] holds the plan's groups as a
//!   [`Deployment`], [`Namespace::path`] the way between two vertices with the
//!   [`Line`] of every hop, and [`Namespace::render`] the graph as Graphviz
//!   text.
//! - the works (namespace `polylogy`): `discover`, `status`, `network`,
//!   `graph`, `place`, `lease`, `leases`, `renew`, `release`, `act`, `vm`,
//!   `calibrate`, `launch`, `works`, `stop`, `agent`, `control-plane`, `claim`,
//!   `path` and `render`.
//!
//! The crate is a wasm-direct guest: it reaches the system through the
//! wasm-direct-core host operations the libraries use, and builds for
//! polyasm targets and for the host from the same source.
#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod agent;
pub mod api;
mod consts;
pub mod deploy;
pub mod io;
pub mod namespace;
pub mod node;
pub mod peers;
pub mod settings;
#[cfg(feature = "works")]
mod works;

pub use polylogy_control::{Fault, Report};
pub use polylogy_graph::{
    AcceleratorClass, Demand, Format, Lease, LeaseMode, Line, Path, PathHop,
    Realm, Workload,
};

pub use self::{
    deploy::{Deployment, Endpoint, Held},
    namespace::{Claim, Device, Namespace},
};

/// The result of every polylogy call.
pub type Result<T, E = Fault> = core::result::Result<T, E>;
