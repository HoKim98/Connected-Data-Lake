//! The machine a Verilog image is.
//!
//! This crate is both halves of one design. It emits it (a backend walks
//! PolyASM and directs the lowering, and every directive becomes one arm of a
//! `case (pc)` in a module this crate writes), and it runs it, over the same
//! registers, the same descending stack pointer and the same one-state
//! -per-directive control flow, with a cycle counter that advances the way the
//! emitted always-block would.
//!
//! Emitting is the machine's work, because emitting
//! Verilog is naming hardware, and hardware lives behind
//! [`::polytime_core::machine::Machine`] and nowhere else.
//!
//! Nothing here allocates, and nothing here reaches a heap even to build a
//! program: the register file is a fixed array whose width is the trait's own
//! parameter, memory is a slice the caller lends, and a host call writes its
//! answer into the caller's slice. That is what makes this crate a believable
//! stand-in for the hardware. It is written under exactly the constraints the
//! hardware has.

#![no_std]

extern crate alloc;

mod consts;
pub mod decode;
pub mod emit;
mod global;
pub mod machine;
pub mod options;
pub mod select;
mod sink;

pub use ::polytime_core::{
    Result,
    environment::Environment,
    machine::{Emitter, Machine},
};

pub use self::{
    machine::VerilogMachine, options::VerilogMachineOptions, select::Selected,
};
