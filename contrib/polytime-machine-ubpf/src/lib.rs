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
//! Packet failures end the complete invocation with `r0 = 0`. Effects before
//! the failed read remain; no caller resumes afterwards. Missing or malformed
//! execution metadata is reported as an environment error instead.
//!
//! All execution storage is borrowed or const-generic. Tracing is feature
//! gated. The optional eBPF [`Helper`] namespace remains separate from the
//! closed PolyASM host-operation namespace.

#![feature(const_trait_impl)]
#![no_std]

extern crate std;

pub mod consts;
pub mod elf;
mod global;
pub mod machine;
pub mod options;
mod packet;
pub mod run;
mod selection;

pub use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::Environment,
    machine::{Emitter, Machine},
};

pub use self::{
    machine::{Helper, HelperCalling, Return, UbpfMachine},
    options::UbpfMachineOptions,
    packet::Packets,
    selection::Selected,
};
