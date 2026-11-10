//! SQL execution over Connected Data Lake guest storage.
#![cfg_attr(feature = "guest", feature(type_alias_impl_trait))]
#![feature(core_float_math)]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod catalog;
mod consts;
mod copy;
pub mod engine;
#[cfg(all(feature = "distributed", feature = "guest"))]
pub mod execution;
pub mod model;
pub mod query;
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
mod rdma;
#[cfg(feature = "guest")]
mod service;
pub mod subring;
mod subring_carrier;
pub mod subring_device;
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
mod subring_jit;
mod subring_sql;
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
mod subring_storage;
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
pub mod subring_topology;
pub mod syntax;
#[cfg(all(feature = "subring-native", target_os = "linux"))]
pub mod transport;
#[cfg(all(feature = "subring-polytime", target_os = "linux"))]
mod transport_signal;

pub use self::{
    engine::Engine,
    model::{
        Catalog, Column, ResultSet, SqlError, SqlResult, StatementResult,
        Table, Value,
    },
};
