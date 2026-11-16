//! Filesystem submission and completion queues over eDMA WebSockets.
#![no_std]

extern crate alloc;

#[cfg(not(windows))]
mod client;
mod consts;
#[cfg(feature = "host")]
pub mod host;
pub mod nvme;
mod queue;
pub mod wire;

#[cfg(not(windows))]
pub use client::Client;
pub use consts::HANDOFF_FIELD;
pub use queue::{Handler, Parameters, serve, serve_mount, serve_nvme};
pub use wire::{Command, Completion, Reply};
