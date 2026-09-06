//! The machine a GPU is.
//!
//! A [`Machine`] is where a directive stops being a decision and becomes an
//! instruction. This one's metal is a streaming multiprocessor and its
//! instructions are PTX: [`GpuMachine`] implements `open`, `close` and the
//! whole `emit_*` family by writing the PTX each directive asks for, and
//! writes one `.entry` afterwards that a launch reaches.
//!
//! # It is one target among several
//!
//! A record is placed on a machine, not a program. This machine emits the
//! records it is given and nothing else, so a guest whose other records went
//! to the kernel, to a design or to a fallback still works. What it needs at
//! that seam is a *launch*: a record here cannot be called, only launched,
//! and a launch is asynchronous, has a geometry, and completes rather than
//! returns. So a caller crossing into this machine crosses through the entry
//! this crate writes, handing it a memory window and a record ordinal, and
//! waits for the launch rather than for a return.
//!
//! Crossing back out is not possible while the kernel runs, which is why
//! [`Emitter::emit_EpipeRunHost`] and each runtime-work row are refused here.
//! A record that must reach the host is a work's `poll`
//! ([`::polyasm_format::work::Role::Poll`]): it returns, and a launch enters
//! it again. Nothing in this crate invents a second way for a record to end
//! and resume, because the format already has one.
//!
//! # It allocates nothing
//!
//! Every buffer is a const-generic array or a slice the caller lends. There
//! is no `extern crate alloc` here.
//!
//! The crate does name `std`, and for one reason: the policy is a `clap`
//! struct, as every policy in this tree is. Nothing outside [`options`]
//! touches it.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

#![feature(const_trait_impl)]
#![no_std]

extern crate std;

pub mod consts;
pub mod emit;
pub mod float;
mod global;
pub mod machine;
pub mod options;
pub mod select;
pub mod sink;

pub use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::Environment,
    machine::{Emitter, Machine},
};

pub use self::{
    machine::{Emitted, GpuMachine},
    options::GpuMachineOptions,
    select::Selected,
};
