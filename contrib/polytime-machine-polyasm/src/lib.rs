//! The machine PolyASM is, which is the one that has to write the file.
//!
//! Every other `polytime-machine-*` crate translates PolyASM into something
//! else. This one's target is the instruction set its input is already
//! expressed in, and two things follow that nothing else in the tree has to
//! answer.
//!
//! # It is the identity case
//!
//! A PolyASM frontend and this machine sit at the two ends of one pipeline, so
//! the pairing should have nothing to do. [`identity`] is that road, and it is
//! a free function, because
//! [`::polytime_core::machine::Machine`] as this tree spells it today is never
//! handed the program, only one directive at a time. The design's `Machine`
//! takes the program through `region` and can therefore take the road from
//! inside; when that lands, this moves into the trait. [`identity`] says so at
//! the site until then.
//!
//! # It owns encoding for every frontend
//!
//! A frontend stops at PolyASM operations and registers. Everything after
//! that is here: encoding, instruction validation, frame layout and byte
//! output. Three modules divide it by who is driving.
//!
//! * [`emit`] is driven by a backend through
//!   [`::polytime_core::machine::Machine`], one directive at a time, into a
//!   const-generic arena, allocating nothing.
//! * [`body`] is driven by a frontend that is still lowering, which hands out
//!   labels before it knows where they land and names relocations against
//!   symbols it has not placed.
//! * [`image`] is what both end in: the `.poly` container, with every
//!   instruction re-read through
//!   [`::polyasm_format::executable::InstructionRecord::new`] before it becomes
//!   one.
//!
//! Nothing in any of them is a second reading of the wire format. Every byte
//! of container is written by `polyasm-format`'s own encoders.
//!
//! # It allocates in one half and not the other
//!
//! [`::polytime_core::machine::Machine`] names no allocator, because a
//! machine can be hardware and hardware has no heap; [`emit`] honours that
//! and writes into an arena the caller sized. [`body`] and [`image`] cannot
//! honour it and do not pretend to: the format's container, section and
//! instruction-stream encoders own `Vec`, and a second copy of them written
//! against a lent slice would be a second reading of the wire format, which
//! is the one thing this crate exists to prevent. So a file is built with a
//! heap and copied into whatever the caller lent.
//!
//! The crate names `std` for one reason: the policy is a `clap` struct, as
//! every policy in this tree is, and `clap`'s derive spells `std` paths.
//! Nothing outside [`options`] touches it.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

#![feature(const_convert)]
#![feature(const_trait_impl)]
#![feature(macro_metavar_expr_concat)]
#![no_std]

extern crate alloc;
extern crate std;

pub mod consts;
pub mod global;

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
    body::{
        BrIf, BrIfNot, Body, Emitted, FrameWord, PopFrameRestore,
        PushFrameSave, Retracted, StackAlloc32, StackFree32,
    },
    consts::{
        ENTRY_RECORD, MEMORY_BYTES, OPERAND_OFFSET, RECORD_ALIGNMENT,
        RECORD_NAME_BYTES, SCRATCH,
    },
    emit::{Called, Fixup, Frame, Opened, PolyasmMachine},
    identity::{identity, passes_through},
    image::{envelope, record_name},
    options::PolyasmMachineOptions,
};
