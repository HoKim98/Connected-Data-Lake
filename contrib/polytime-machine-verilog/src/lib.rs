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
//! Execution allocates nothing: the register file and return stack are fixed
//! arrays, private slots are prepared from the image at construction, and
//! linear memory is a slice the caller lends. Circuit assembly
//! keeps emitted arm ranges in an allocation and combines them into one
//! register file and one bounded return stack. The final module samples its
//! `record` and packed `arguments` inputs while reset is asserted; argument
//! register zero occupies the lowest `XLEN` bits.

#![no_std]

extern crate alloc;

mod bulk;
mod consts;
pub mod decode;
pub mod emit;
mod frame;
mod global;
pub mod machine;
pub mod options;
mod rtl;
pub mod select;
mod sink;

pub use ::polytime_core::{
    Result,
    environment::Environment,
    machine::{Emitter, Machine},
};

pub use self::{
    machine::{Body, Creating, VerilogMachine},
    options::VerilogMachineOptions,
    select::Selected,
};
