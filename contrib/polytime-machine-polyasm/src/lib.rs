//! PolyASM machine: is the target `polyasm`, under the Machine impl of
//! [`PolyasmMachine`].
//!
//! The machine PolyASM is, which is the one that writes the file.
//!
//! Every other `polytime-machine-*` crate translates PolyASM into something
//! else. This one's target is the instruction set its input is already
//! expressed in, and two things follow that this crate alone answers.
//!
//! # It is the identity case
//!
//! A PolyASM frontend and this machine sit at the two ends of one pipeline, so
//! the pairing has nothing to do. [`identity`] is that road for a caller
//! holding bytes, and [`::polytime_core::machine::Machine::region`], which
//! takes the program, is the same road inside the machine:
//! [`PolyasmMachine`] overrides it and passes a program that carries its
//! container through step for step, with the spelling its frontend chose.
//!
//! # It owns encoding for every frontend
//!
//! A frontend stops at PolyASM operations and registers. Everything after
//! that is here: encoding, instruction checks, frame layout and byte output.
//! Three modules divide it by who is driving.
//!
//! - [`emit`] is driven by a backend through
//!   [`::polytime_core::machine::Machine`], one directive at a time, into a
//!   const-generic arena, allocating nothing.
//! - [`body`] is driven by a frontend that is still lowering, which hands out
//!   labels before it knows where they land and names relocations against
//!   symbols it has yet to place. Its [`PacketRow`] and [`RegisterRow`] are the
//!   one spelling of a packet site and of a register-instruction call every
//!   frontend shares.
//! - [`image`] is what both end in: the `.poly` container, with every
//!   instruction re-read through
//!   [`::polyasm_format::executable::InstructionRecord::new`] before it becomes
//!   one, and [`envelope`] its one writer.
//!
//! Every byte of container is written by `polyasm-format`'s own encoders, the
//! one reading of the wire format.
//!
//! # It allocates in one half and leaves the other heap-free
//!
//! [`::polytime_core::machine::Machine`] names zero allocators, because a
//! machine is hardware as often as software and hardware has no heap; [`emit`]
//! honours that and writes into an arena the caller sized. [`body`] and
//! [`image`] build on the format's container, section and instruction-stream
//! encoders, which own `Vec`, and a copy of them written against a lent slice
//! would be a second reading of the wire format, the one thing this crate
//! exists to prevent. So a file is built with a heap and copied into whatever
//! the caller lent.
//!
//! The crate names `std` for one reason: the policy is a `clap` struct, as
//! every policy in this tree is, and `clap`'s derive spells `std` paths.
//! [`options`] alone touches it.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Every span goes through [`::wasm_direct_core::tracing`], which the
//! `tracing` feature of `wasm-direct-core` switches on.

#![expect(
    internal_features,
    reason = "`rustc_attrs` gives the declarative macros of this crate the \
              mixed-site hygiene that keeps the names of their items at the \
              call site"
)]
#![feature(const_trait_impl)]
#![feature(decl_macro)]
#![feature(macro_attr)]
#![feature(rustc_attrs)]
#![no_std]

extern crate alloc;
extern crate std;

mod consts;

mod body;
mod emit;
mod identity;
pub mod image;
mod options;
pub(crate) mod rows;
mod select;

use ::polytime_core::Result;

// `polytime-frontend-llvm` and `polytime-frontend-cranelift` write a record's
// PolyASM body through these rows and frames, and `polytime-machine-npu`
// outlines a region through the body: each reads them here.
pub use ::polytime_core::machine::Emitter;

pub use self::{
    body::{Body, Emitted, FrameWord, PacketRow, RegisterRow, Retracted},
    consts::{OPERAND_OFFSET, SCRATCH},
    emit::PolyasmMachine,
    options::PolyasmMachineOptions,
};
