//! The machine PolyASM is, which is the one that has to write the file.
//!
//! Every other `polytime-machine-*` crate translates PolyASM into something
//! else. This one's target is the instruction set its input is already
//! expressed in, and two things follow that nothing else in the tree has to
//! answer.
//!
//! # It is the identity case
//!
//! A PolyASM frontend and this machine sit at the two ends of one pipeline,
//! so the pairing should have nothing to do. [`identity`] is that road, and
//! it is a free function rather than a method because
//! [`::polytime_core::machine::Machine`] as this tree spells it is never
//! handed the program -- only one directive at a time. The design's `Machine`
//! takes the program and can therefore take the road from inside; this one
//! cannot, and [`identity::identity`] documents the difference at the place
//! it bites.
//!
//! # It owns byte output for every frontend
//!
//! A frontend stops at PolyASM operations and registers. Turning those into a
//! `.poly` file -- framing each instruction, validating it against the
//! instruction set, laying records out, placing relocations, importing the
//! host calls the body reaches, writing the container header -- is this
//! crate's, and [`image`] is where it lives. Nothing there is a second
//! reading of the format: every byte is written by `polyasm-format`'s own
//! encoders and every instruction is re-read through
//! [`::polyasm_format::executable::InstructionRecord::new`] before it becomes
//! one.
//!
//! # Where the emitter comes from
//!
//! The half that turns one directive into one instruction is imported from
//! `polytime-machine-pulley`, whose own documentation opens "The machine
//! PolyASM bytecode is" -- it is this crate's emitter under another crate's
//! name. [`machine`] says why it is imported rather than copied, and what
//! moving it here would change, which is nothing above [`PolyasmMachine`].
//!
//! # It allocates in one half and not the other
//!
//! [`::polytime_core::machine::Machine`] names no allocator, because a
//! machine may be hardware and hardware has no heap; the emitter honours that
//! and writes into a const-generic arena the caller sized. Byte output cannot
//! honour it and does not pretend to: the format's container, section and
//! instruction-stream encoders own `Vec`, and a second copy of them written
//! against a lent slice would be a second reading of the wire format, which
//! is the one thing this crate exists to prevent. So the file is built with a
//! heap and copied into whatever the caller lent.
//!
//! The crate names `std` for one reason: the policy is a `clap` struct, as
//! every policy in this tree is, and `clap`'s derive spells `std` paths.
//! Nothing outside [`options`] touches it.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

#![no_std]

extern crate alloc;
extern crate std;

pub mod consts;
pub mod global;

pub mod identity;
pub mod image;
pub mod machine;
pub mod options;

pub use ::polytime_core::{Result, capability::Capabilities, machine::Machine};

pub use self::{
    consts::{
        ENTRY_RECORD, MEMORY_PAGES, OPERAND_OFFSET, RECORD_ALIGNMENT,
        RECORD_NAME_BYTES,
    },
    identity::{identity, passes_through},
    machine::{
        Called, Fixup, Frame, Opened, PolyasmMachine, PolyasmMachineOptions,
        record_name,
    },
    options::PolyasmImageOptions,
};
