//! SQL execution over Connected Data Lake guest storage.
#![cfg_attr(feature = "guest", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod engine;
pub mod catalog;
pub mod model;
pub mod query;
pub mod syntax;
mod copy;
pub mod subring;
pub mod subring_device;
mod subring_carrier;
mod subring_sql;
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
mod rdma;
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
mod subring_jit;
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
mod subring_storage;
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
pub mod subring_topology;
#[cfg(all(feature = "subring-native", target_os = "linux"))]
pub mod transport;
#[cfg(all(feature = "subring-polytime", target_os = "linux"))]
mod transport_signal;
#[cfg(all(feature = "guest", feature = "distributed"))]
pub mod execution;
#[cfg(feature = "guest")]
mod service;

pub use engine::Engine;
pub use model::{Catalog, Column, ResultSet, SqlError, SqlResult, StatementResult, Table, Value};
