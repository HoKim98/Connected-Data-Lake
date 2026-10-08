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
//!
//! [`Program::from_instructions`] accepts a self-contained raw instruction
//! image. [`Program::linked`] instead owns its [`LinkedData`] and typed
//! [`MapValueRelocation`] sites. These sites point to zeroed native
//! `LD_IMM64` pairs; their offsets are relative to `LinkedData::bytes`.
//! [`Program::encode`] stores linked images as one ELF64 `EM_BPF` object
//! containing `.text`, `.data`, and `R_BPF_64_64` relocations. Encoding and
//! decoding never need Linux resources or embed a descriptor in an artifact.
//!
//! With the `std` feature on Linux, `LinuxProgram::load` allocates and
//! initializes a distinct array-map value for each load. Only its temporary
//! load buffer receives `BPF_PSEUDO_MAP_VALUE` and the owned descriptor.
//! Loaded programs retain their data independently of the original artifact.
//! `read_data`, `update_data`, and `reset_data` observe, replace, and restore
//! that same allocation; a test-run repeat retains writes between invocations.

#![cfg_attr(all(feature = "std", target_os = "linux"), feature(macro_attr))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod consts;
mod object;
mod program;
#[cfg(all(feature = "std", target_os = "linux"))]
pub mod sys;

pub use self::program::{
    LinkedData, LinkedProgram, MapValueRelocation, Program,
};
#[cfg(all(feature = "std", target_os = "linux"))]
pub use self::sys::linux::{
    AttachXdp, DataUpdate, Interface, LinuxProgram, Load, ProgramType, TestRun,
    TestRunOutput, XdpLink, XdpMode,
};
pub use ::polytime_machine_ebpf::{INSTRUCTION_BYTES, Insn};
pub use ::wasm_direct_core::result::Result;
