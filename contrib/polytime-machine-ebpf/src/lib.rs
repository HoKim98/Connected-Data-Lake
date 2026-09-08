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
//! So a spelling eBPF forced (a comparison that is a branch-and-move run, a
//! sign extension that is two shifts, a wide constant that is two slots) is
//! chosen once.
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
//! One refusal is this crate's and is a property of a road rather than of the
//! target. eBPF spells a call into another body of the same program as a
//! displacement from the calling instruction to the callee's first slot, and
//! where that slot lies is a fact about every record. The directive family
//! writes the call and records a [`Relocation`] naming the record, so a link
//! step fills the displacement in; a selection is handed one record's steps
//! and `finish` answers a byte count, so it has neither the fact nor anywhere
//! to defer it, and it refuses. [`select::unresolved`] answers the ordinal
//! the refusal names, because an error here is a category and carries no
//! text a caller could read the record out of.
//!
//! One more is a demand and not an absence, and it is stated in
//! [`Capabilities`]: the loader takes a body only where every loop is shown
//! to end. It cannot be decided at this boundary, because a machine is
//! directed one step at a time and never sees the shape of the body it is
//! writing, which is exactly why it is declared rather than discovered. It is
//! declared as [`consts::REQUIRES`], the plugin roles this emission stands
//! on, and naming `loops` there *is* the demand: a placement assembles the
//! chain, reads the verdict that plugin reached over the record's own steps,
//! and never sends a body the loader would reject. A second field beside the
//! name would be a second answer to one question. What the verifier will hold
//! a program *to* (how many instructions it may carry, how deep it may call)
//! is a ceiling, so it is a check's and a plugin's and no field of this
//! machine's.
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

mod abi;
pub mod consts;
mod global;
mod packet;
mod spill;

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
        BpfMachine, DataBinding, DataRelocation, Fixup, INSTRUCTION_BYTES,
        Insn, MAX_STACK_BYTES, Opened, Relocation, SymbolRelocation,
    },
    options::BpfMachineOptions,
    select::{Assembler, Bytes, Counted, Selected, Sink, Slots},
};
