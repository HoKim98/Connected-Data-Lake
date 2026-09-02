//! The machine userspace BPF is.
//!
//! One instruction set, two machines. `polytime-machine-ebpf` writes the
//! words; this crate writes the same words and then runs them, in this
//! process, with no verifier above it and no external runtime beneath it.
//! Every instruction it executes was emitted by
//! [`::polytime_machine_ebpf::BpfMachine`] and decoded by [`run`] out of the
//! encodings that crate publishes, so there is one specification of eBPF in
//! this tree and not two.
//!
//! # What it is here to answer
//!
//! Kernel eBPF and userspace BPF share an instruction set entirely. If the
//! difference between them can be carried by
//! [`::polytime_core::capability::Capabilities`] alone, then `Capabilities`
//! is expressive enough to be the thing a placement decision reads. Most of
//! it can: the ground, the heap, the linear window, the frame, the call
//! depth and the signed divide are all fields there, and this machine's
//! answers differ from the kernel machine's in exactly those six.
//!
//! Two things cannot. Nothing in `Capabilities` says how many instructions a
//! program may hold, and nothing says whether every loop in it must be
//! provably bounded. Both are real limits, both are what a verifier is for,
//! and both are what separates a body that may be placed in the kernel from
//! one that may not. They live in [`options::UbpfMachineOptions`] here and in
//! `BpfMachineOptions` there, which means a placement decision that reads
//! only `Capabilities` will believe a body fits the kernel when it does not.
//!
//! # It is one target among several
//!
//! A record is placed on a machine, not a program. This machine emits and
//! runs whatever records were given to it and nothing more, so a guest whose
//! other records went to a design, a kernel or a fallback still works: what
//! it needs at that seam is an entry ordinal it can be called with and a
//! frame it does not share, both of which it already has. What it cannot do
//! is call *out* to a record placed elsewhere -- an eBPF call is a
//! displacement within one program -- so a boundary crossing has to arrive
//! as a host call, which is the one directive here that already means "leave
//! this machine".
//!
//! # It allocates nothing
//!
//! The register file, the return stack and the emitter's arena are all
//! const-generic arrays, and linear memory is a slice the caller lends. There
//! is no `extern crate alloc` here.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

#![no_std]

extern crate std;

pub mod consts;
mod global;
pub mod machine;
pub mod options;
pub mod run;

pub use ::polytime_core::{Result, capability::Capabilities, machine::Machine};

pub use self::{
    machine::{Return, UbpfMachine},
    options::UbpfMachineOptions,
};
