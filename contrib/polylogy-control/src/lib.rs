//! polylogy-control: the sole hardware writer of polylogy.
//!
//! Every change polylogy makes to a node's hardware runs through this crate:
//! driver binding, `driver_override`, probing, automatic probing, function
//! reset, removal and rescan through sysfs writes; DPC and ACS registers at
//! the offsets the capability lists report; kernel modules through
//! `insmod`, `rmmod` and `modprobe` with automatic probing paused; VFIO
//! handover of single-member IOMMU groups; qemu VMs with a root port per
//! function or the host switch grouping; cgroups and launches. Each action
//! reads its state back.
//!
//! The lease ledger in `<state>/leases` decides who holds which function.
//! A lease takes the ledger lock and the external locks its accelerator
//! class names, records the previous binding of every function before the
//! first write, and returns each function to that binding on release or on
//! TTL reclaim once its holder is gone.
//!
//! The crate is a wasm-direct guest library: the same source builds for
//! polyasm targets and, with `std`, for the host, and reaches the system
//! only through the wasm-direct-core host operations (`fs`, `fs_stream`,
//! `pipe`, `process`, `clock`, `time`).
#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![feature(decl_macro)]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod action;
pub mod attr;
pub mod cgroup;
pub mod config;
mod consts;
pub mod fault;
pub mod kmod;
pub mod launch;
pub mod ledger;
pub mod lock;
pub mod pci;
pub mod process;
pub mod vfio;
pub mod vm;
#[cfg(feature = "works")]
mod works;

pub use self::{
    action::{Action, Outcome},
    config::Config,
    fault::{Fault, Result},
    launch::{Launch, Runtime},
    ledger::{Ledger, Report, Request, Standing, Survey},
    vm::VmSpec,
};
