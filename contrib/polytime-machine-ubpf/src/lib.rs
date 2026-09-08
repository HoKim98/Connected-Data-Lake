//! The machine userspace BPF is.
//!
//! One instruction set, two machines. `polytime-machine-ebpf` writes the
//! words; this crate writes the same words and then runs them, in this
//! process, with no verifier above it and no external runtime beneath it.
//! Every instruction it executes is emitted directly into this machine's own
//! arena and decoded by [`run`] from the encodings
//! `polytime-machine-ebpf` publishes, so there is one instruction vocabulary
//! in this tree and not two.
//!
//! # What it is here to answer
//!
//! Kernel eBPF and userspace BPF share an instruction set entirely. If the
//! difference between them can be carried by
//! [`::polytime_core::capability::Capabilities`] alone, then `Capabilities` is
//! expressive enough to be the thing a placement decision reads. It can: the
//! ground, the heap, the linear window, the frame and the signed divide are
//! all fields there, and so is the last one, `Capabilities::requires`, which
//! names the plugins a machine's emission depends on. That is what a verifier
//! is here: the kernel machine names `loops` and this one names nothing, and
//! a placement reads the proof the named plugin reached. Every ceiling stays
//! outside, on steps, on instructions and on call depth alike, because a
//! ceiling is a check and a check is a plugin's.
//!
//! So this machine's answers differ from the kernel machine's in exactly those
//! six fields and in nothing else. Nothing above reads which of the two it is
//! holding, and [`options::UbpfMachineOptions::as_the_kernel_would`] turns one
//! into the other by changing numbers rather than by changing a code path,
//! which is the check on the claim: are `Capabilities` still missing a field,
//! that function could not be written.
//!
//! # It is one target among several
//!
//! A record is placed on a machine, not a program. This machine emits and runs
//! whatever records are given to it and nothing more, so a guest whose other
//! records went to a design, a kernel or a fallback still works: what it needs
//! at that seam is an entry ordinal it can be called with and a frame it does
//! not share, both of which it holds. What it cannot do is call *out* to
//! a record placed elsewhere (an eBPF call is a displacement within one
//! program), so a boundary crossing has to arrive as a host call, which is the
//! one directive here that means "leave this machine".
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
};
