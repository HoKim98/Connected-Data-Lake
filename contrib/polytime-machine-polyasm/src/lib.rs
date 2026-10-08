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
//! `tracing` feature switches on.

#![feature(const_trait_impl)]
#![feature(macro_attr)]
#![no_std]

extern crate alloc;
extern crate std;

pub mod consts;

pub mod body;
pub mod emit;
pub mod identity;
pub mod image;
pub mod options;
pub(crate) mod rows;
pub mod select;

pub use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::Environment,
    machine::{Emitter, Machine},
};

pub use self::{
    body::{Body, Emitted, FrameWord, PacketRow, RegisterRow, Retracted},
    consts::{
        ENTRY_RECORD, MEMORY_BYTES, OPERAND_OFFSET, RECORD_ALIGNMENT,
        RECORD_NAME_BYTES, SCRATCH,
    },
    emit::{Called, Fixup, Frame, Opened, PolyasmMachine},
    identity::{identity, passes_through},
    image::{envelope, record_name},
    options::PolyasmMachineOptions,
};
