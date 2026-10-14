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
#[cfg(all(feature = "guest", feature = "distributed"))]
pub mod execution;
#[cfg(feature = "guest")]
mod service;

pub use engine::Engine;
pub use model::{Catalog, Column, ResultSet, SqlError, SqlResult, StatementResult, Table, Value};
