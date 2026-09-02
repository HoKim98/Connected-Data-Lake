//! The machine eBPF is.
//!
//! A [`Machine`] is where a step stops being a decision and becomes an
//! instruction. This one's metal is the kernel's virtual machine:
//! [`BpfMachine`] answers `select` with a [`Selected`] that carries the
//! step's names, and `finish` with the eBPF instruction words those names
//! become.
//!
//! # The lowering lives in one place
//!
//! Two roads reach the instructions. `select` and `finish` are the road the
//! design names, and the `emit_*` family a backend walks is the older one.
//! Neither owns the lowering: both run [`Assembler`], over the same instruction
//! vocabulary, and differ only in what they write into, a directive fills this
//! machine's own arena of [`Insn`], and a selection fills the caller's bytes.
//! So a spelling eBPF forced (a comparison that is three instructions, a sign
//! extension that is two shifts, a wide constant that is two slots) is chosen
//! once.
//!
//! # It is the target whose refusals matter most
//!
//! Every other machine in this tree can spell most of what a directive asks
//! for. eBPF cannot, and the refusals are not gaps in this crate:
//!
//! * There is no vector unit and no floating step.
//! * There is no bulk copy, fill or compare.
//! * There is no signed divide below the newer instruction set.
//! * There is no indirect call that returns.
//! * There is no trap; a refusal is a status and an exit.
//! * There is no stack pointer a program may move: the frame is a fixed five
//!   hundred and twelve bytes.
//! * There is no linear window at all. Everything outside the frame needs a
//!   pointer the kernel verifier proved, and that proof is not something the
//!   trait can carry or this machine can make.
//!
//! Two more are limits, and both are stated in
//! [`Capabilities`]: a program may hold no more instructions than the
//! verifier's budget, and every loop must be shown to end. Neither can be
//! decided at this boundary (a machine is directed one step at a time and never
//! sees the shape of the body it is writing), which is exactly why they are
//! declared rather than discovered. A placement reads `instruction_limit` and
//! `bounded_loops` before a record is walked, so a body the loader would reject
//! is not sent here at all, and the second of them is checked against a *proof*
//! over the record's steps and never against what the image claimed about
//! itself.
//!
//! # It allocates nothing
//!
//! A machine can be hardware, and hardware has no heap. Every buffer is a
//! const-generic array the caller sized and every answer is written into one.
//! There is no `extern crate alloc` here and nothing in the [`Machine`]
//! implementation reaches for a heap, a `Vec` or a `String`.
//!
//! The crate does name `std`, and for exactly one reason: the policy is a
//! `clap` struct, as every policy in this tree is, and `clap`'s derive spells
//! `std` paths. Nothing outside [`options`] touches it.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

#![feature(const_trait_impl)]
#![no_std]

extern crate std;

pub mod consts;
mod global;

pub mod emit;
pub mod options;
pub mod select;

pub use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::Environment,
    machine::{Emitter, Machine},
};

pub use self::{
    emit::{
        BpfMachine, CALL_DEPTH_LIMIT, Fixup, INSTRUCTION_BYTES, Insn,
        MAX_STACK_BYTES, Opened, Relocation,
    },
    options::BpfMachineOptions,
    select::{Assembler, Bytes, Counted, Selected, Sink, Slots},
};
