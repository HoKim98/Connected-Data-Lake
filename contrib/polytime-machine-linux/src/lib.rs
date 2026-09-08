//! Linux ownership of an emitted eBPF program.
//!
//! `polytime-machine-ebpf` ends at instruction words.  This crate begins at
//! those words and owns every Linux resource made from them: verifier logs,
//! program descriptors, test-run buffers, and XDP links.  Keeping that
//! boundary outside the emitter lets the same words run under the independent
//! userspace machine without teaching either machine about Linux.
//!
//! No C runtime is used.  The `bpf` system call is spelled per architecture
//! in [`sys`], and successful descriptors immediately become owned Rust file
//! descriptors whose drops are the kernel's detach and unload operations.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod object;
mod program;
#[cfg(all(feature = "std", target_os = "linux"))]
pub mod sys;

pub use self::program::{LinkedData, LinkedProgram, MapValueRelocation, Program};
#[cfg(all(feature = "std", target_os = "linux"))]
pub use self::sys::linux::{
    AttachXdp, Interface, LinuxProgram, Load, ProgramType, TestRun,
    TestRunOutput, XdpLink, XdpMode,
};
pub use ::polytime_machine_ebpf::{INSTRUCTION_BYTES, Insn};
pub use ::wasm_direct_core::result::Result;
