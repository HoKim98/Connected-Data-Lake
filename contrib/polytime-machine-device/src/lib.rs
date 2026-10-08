//! Hosted execution boundaries for non-CPU Polytime machine artifacts.
//!
//! Emitters stop at Verilog, PTX, AArch64 assembly, or P4.  This crate owns
//! the next boundary: invoking a named tool without a shell, checking every
//! child status, and confirming that a claimed artifact exists on disk.
//! Hardware launchers stay explicit, so a missing CUDA device, FPGA
//! programmer, DPA runtime, or P4 switch ends as an error and every success
//! comes from the hardware itself.

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(feature = "std", feature(macro_attr))]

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
