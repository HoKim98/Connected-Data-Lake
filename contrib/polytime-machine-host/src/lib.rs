//! The machine this host itself is.
//!
//! Every hardware dependency lives in a `polytime-machine-*` crate and is
//! reached through [`::polytime_core::machine::Machine`], so nothing above
//! names the hardware it runs on.
//!
//! [`HostMachine`] is that boundary answered by the processor this process
//! already runs on: a register file that is a fixed array, a linear memory
//! the caller lends, and a host call that writes its answer into the
//! caller's slice. Nothing the trait reaches allocates, so the same
//! implementation shape serves a machine with no heap at all.
//!
//! The crate carries three things beside the machine. [`step`] is what a
//! record becomes here: this host interprets PolyASM, so a lowering directive
//! becomes one entry of the flat step table an interpreting machine fetches
//! from, written into a caller's slice rather than onto a heap.
//!
//! The other two are these. [`options`] is the one
//! place a tuning decision is spelled, as a `clap` struct with a long name,
//! an environment variable and a default. [`scenario`] is the guest side:
//! a test or
//! a closed set of body shapes written as PolyASM, so a test or a benchmark
//! of any machine drives the same work through each of them.

#![no_std]

extern crate alloc;
extern crate std;

mod consts;
mod global;

pub mod encode;
pub mod machine;
pub mod native;
pub mod options;
pub mod scenario;
pub mod step;

pub use ::polytime_core::{
    Result,
    environment::Environment,
    machine::Machine,
};

pub use self::{
    encode::{Assembler, Entry, Kind},
    machine::HostMachine,
    native::NativeMachine,
    options::{HostMachineOptions, NativeMachineOptions},
    step::{Step, StepKind},
};
