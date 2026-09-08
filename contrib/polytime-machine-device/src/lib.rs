//! Hosted execution boundaries for non-CPU Polytime machine artifacts.
//!
//! Emitters stop at Verilog, PTX, AArch64 assembly, or P4.  This crate owns
//! the next boundary: invoking a named tool without a shell, checking every
//! child status, and proving that a claimed artifact was actually produced.
//! Hardware launchers remain explicit, so the absence of a CUDA device,
//! FPGA programmer, DPA runtime, or P4 switch can never become a successful
//! software fallback.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod target;

#[cfg(feature = "std")]
mod artifact;
#[cfg(feature = "std")]
mod command;
#[cfg(feature = "std")]
pub mod dpu;
#[cfg(feature = "std")]
pub mod error;
#[cfg(feature = "std")]
pub mod fpga;
#[cfg(feature = "std")]
pub mod gpu;
#[cfg(feature = "std")]
pub mod p4;

#[cfg(feature = "std")]
pub use self::{
    artifact::{Artifact, BuildOutput},
    command::{
        EnvironmentVariable, ExternalCommand, ProcessOutput, ProcessStatus,
    },
    error::{Error, Result, Tool},
};
