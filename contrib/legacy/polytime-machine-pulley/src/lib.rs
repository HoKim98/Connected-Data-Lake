//! Retired: this is `polytime-machine-polyasm` under the wrong name.
//!
//! The opening sentence below is the finding. This crate is named for
//! Pulley, which is Wasmtime's interpreter bytecode, and it emits PolyASM --
//! `Opcode::XmovFp` for a frame pointer, PolyASM's packed register halfword,
//! operand schemas read off `Opcode::operand_layout`. It is the emitting half
//! of the machine `DESIGN.md` names `polytime-machine-polyasm`, which did not
//! exist when this was written.
//!
//! `emit.rs` and its tests now live in `contrib/polytime-machine-polyasm`,
//! beside the container half they always needed and never had. Its policy
//! flags were renamed off `--polytime-pulley-*` in the move. Nothing depends
//! on this crate and it is no longer a workspace member; it is kept only so
//! the history of the name is readable.
//!
//! The machine PolyASM bytecode is.
//!
//! A [`Machine`] is where a directive stops being a decision and becomes an
//! instruction. This one's metal is bytecode: [`PulleyMachine`] implements
//! `open`, `close` and the whole `emit_*` family by writing the named PolyASM
//! instruction each directive asks for, together with the operand bytes that
//! instruction's own schema takes.
//!
//! It is separate from `polytime-backend-pulley` and meets it nowhere. That
//! crate decides *how* a body is reached and reaches it by stepping; this one
//! is what a body becomes when something emits for Pulley instead. The two
//! sit at opposite ends of the interpret-versus-compile axis and neither
//! names the other.
//!
//! # Nothing here is ever benchmarked
//!
//! Pulley is not a fast target and this crate is not an attempt at one. It
//! exists to show that [`Machine`] can express a bytecode target as well as
//! it expresses silicon, which is a question about expressiveness and
//! correctness and not about speed. So there is no bench target here, no
//! `benches` directory, no criterion, and nothing in this crate may be linked
//! into one: a lane that emits bytecode measured beside a lane that emits
//! machine code would report the difference between an interpreter and a
//! compiler under the name of whatever else was being compared. Every test
//! here asserts on the bytes that were written and on the instructions they
//! were written as. None of them reads a clock.
//!
//! # It allocates nothing
//!
//! A machine may be hardware, and hardware has no heap. Every buffer is a
//! const-generic array the caller sized and every answer is written into one.
//! There is no `extern crate alloc` here and nothing in the [`Machine`]
//! implementation reaches for a heap, a `Vec` or a `String`.
//!
//! The crate does name `std`, and for exactly one reason: the tuning policy
//! is a `clap` struct, as every tuning policy in this tree is, and `clap`'s
//! derive spells `std` paths. Nothing outside [`options`] touches it. That is
//! friction worth naming rather than hiding -- a machine that must run where
//! there is no operating system cannot carry an argument parser, so a bare
//! target would want the policy handed to it as the plain value
//! [`PulleyMachineOptions`] already is.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

#![no_std]

extern crate std;

mod consts;
mod global;

pub mod emit;
pub mod options;

pub use ::polytime_core::{Result, capability::Capabilities, machine::Machine};

pub use self::{
    emit::{Fixup, Frame, NO_STEP, Opened, PulleyMachine, Relocation},
    options::PulleyMachineOptions,
};
