//! Shared records and eDMA operations of the host controller and gateway guest.
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod auth;
pub mod config;
pub mod control;
pub mod io;
pub mod identity;
pub mod model;
pub mod storage;

pub use config::Config;
pub use model::{Document, Resource, ResourceKind, User};

pub mod desktop;
pub mod filesystem;

pub mod telemetry;
