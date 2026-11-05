//! Device machine: is the target `device`, under the Environment impl of
//! [`Runner`].
//!
//! Hosted execution boundaries for non-CPU Polytime machine artifacts.
//!
//! Emitters stop at Verilog, PTX, AArch64 assembly, or P4.  This crate owns
//! the next boundary: invoking a named tool without a shell, checking every
//! child status, and confirming that a claimed artifact exists on disk.
//! Hardware launchers stay explicit, so a missing CUDA device, FPGA
//! programmer, DPA runtime, or P4 switch ends as an error and every success
//! comes from the hardware itself. [`Runner`] is that boundary under
//! `polytime_core::environment::Environment`: entering the artifact runs the
//! runner once and its exit code lands in register zero.
//!
//! The runners spawn processes and read files, so the crate builds on `std`
//! in every configuration.

#![feature(macro_attr)]

extern crate alloc;

mod artifact;
mod command;
pub mod dpu;
pub mod environment;
pub mod error;
pub mod fpga;
pub mod gpu;
pub mod p4;
pub mod target;

pub use self::{
    artifact::{Artifact, BuildOutput},
    command::{
        EnvironmentVariable, ExternalCommand, ProcessOutput, ProcessStatus,
    },
    environment::{Launching, Runner},
    error::{Error, Result, Tool},
};
