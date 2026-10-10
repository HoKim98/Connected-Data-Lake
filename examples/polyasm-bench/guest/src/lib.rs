//! The works one measurement times on every engine.
//!
//! Every work is published in the `yield` namespace under the name the
//! scenario lists carry, and each one isolates one cost: entering and polling
//! a work, yielding to the guest or the host, copying a block, allocating
//! blocks, compiling and running a regular expression, and three academic
//! kernels over fixed inputs.
//!
//! The works stand behind the `export` feature, on by default. A host that
//! links this crate for its inputs and kernels builds it without them,
//! because every work imports the host interface the benchmarker supplies.

#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

#[cfg(feature = "export")]
extern crate alloc;

pub mod consts;
pub mod kernels;
#[cfg(feature = "export")]
mod works;
