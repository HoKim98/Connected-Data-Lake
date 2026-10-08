//! The independent Rust userspace BPF machine.
//!
//! Adopted Linux/uBPF words execute in this crate's fixed register file and
//! return stack. Typed PolyASM instructions emit directly into the same arena.
//! No external BPF runtime is called.
//!
//! [`Packets`] lends packet metadata and immutable storage separately from
//! mutable guest memory. Linux ABS/IND instructions resolve their skb token in
//! `r6`; native PolyASM packet instructions name the context explicitly and
//! preserve full-width offsets and boundary addresses. Their encoding carries
//! the existing PolyASM opcode tag in a userspace-only instruction envelope.
//! It is not a Linux kernel BPF artifact or an eBPF helper call.
//!
//! Failed ABS/IND reads end the complete invocation with `r0 = 0`. Effects
//! before the failed read remain; no caller resumes afterwards. Missing or
//! malformed execution metadata is reported as an environment error instead.
//!
//! `PacketDataRange` uses its own userspace word: opcode `0xe8`, answer/start
//! register nibbles, offset `0x1500 | end`, and an unsigned u32 immediate. Its
//! false result continues the caller. A true result grants exactly that prefix
//! to the original start pointer, its full-width spills and its call copies.
//! Reloading a boundary creates a new origin and cannot inherit that proof.
//!
//! All execution storage is borrowed or const-generic. Tracing is feature
//! gated. The optional eBPF [`Helper`] namespace remains separate from the
//! closed PolyASM host-operation namespace.

#![feature(const_trait_impl)]
#![feature(macro_attr)]
#![no_std]

extern crate std;

pub mod consts;
mod copy;
pub mod elf;
mod frame;
pub mod machine;
pub mod options;
mod packet;
mod private;
mod product;
pub mod run;
mod selection;

pub use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::Environment,
    machine::{Emitter, Machine},
};

pub use self::{
    machine::{
        DataSymbol, DataSymbols, Helper, HelperCalling, Return, Stack,
        UbpfMachine,
    },
    options::UbpfMachineOptions,
    packet::Packets,
    selection::Selected,
};
