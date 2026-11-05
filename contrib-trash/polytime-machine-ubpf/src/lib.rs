//! uBPF machine: is the target `ubpf`, under the Machine impl of
//! [`UbpfMachine`].
//!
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
//! the existing PolyASM opcode tag in a userspace-only instruction envelope,
//! apart from Linux kernel BPF artifacts and eBPF helper calls.
//!
//! Failed ABS/IND reads end the complete invocation with `r0 = 0`. Effects
//! before the failed read remain; no caller resumes afterwards. Missing or
//! malformed execution metadata is reported as an environment error instead.
//!
//! `PacketDataRange` uses its own userspace word: opcode `0xe8`, answer/start
//! register nibbles, offset `0x1500 | end`, and an unsigned u32 immediate. Its
//! false result continues the caller. A true result grants exactly that prefix
//! to the original start pointer, its full-width spills and its call copies.
//! Reloading a boundary creates a new origin, which starts with an empty
//! grant.
//!
//! Instruction and guest storage are borrowed or const-generic. The optional
//! safe profile owns provenance metadata bounded by the lent stack and call
//! depth. Tracing goes through
//! `::wasm_direct_core::tracing`. The optional eBPF [`Helper`] namespace
//! remains separate from the
//! closed PolyASM host-operation namespace.

#![allow(
    clippy::as_conversions,
    reason = "every cast is the eBPF conversion the instruction set defines: \
              the 32-bit subregister, the sign reinterpretation and the \
              immediate extension the machine steps"
)]
#![feature(const_trait_impl)]
#![feature(macro_attr)]
#![no_std]

extern crate std;

mod admission;
mod assembly;
mod consts;
mod copy;
mod elf;
mod frame;
mod machine;
#[cfg(all(feature = "native", target_arch = "x86_64", target_os = "linux"))]
pub(crate) mod native;
mod options;
mod packet;
mod private;
mod product;
pub(crate) mod profile;
mod run;
mod selection;

// `wasm-direct`'s machine route allocates registers against this machine's
// register map and lends it the stack, the packets and the data symbols a
// run reads: it names these here.
pub use self::assembly::assemble;
pub use self::consts::{ALLOCATED_REGISTERS, ARGUMENT_REGISTERS, KERNEL_CALLS};
pub use self::elf::{DataSymbol as ElfDataSymbol, Elf, ElfError, HelperSymbol};
pub use self::machine::{
    DataSymbol, DataSymbols, Helper, HelperCalling, Stack, TraceCalling,
    Tracer, UbpfMachine,
};
pub use self::options::UbpfMachineOptions;
pub use self::packet::Packets;
pub use self::profile::{
    ExecutionProfile, RegionKind, ResultKind, SafeHelper, SafeRegion,
};

#[cfg(all(
    feature = "native",
    target_arch = "x86_64",
    target_os = "linux"
))]
pub use self::native::{
    CallbackEntry, Executable, FieldLoad, InstructionImage, MAX_INSTRUCTIONS,
    NativeHelper, NativeImage, NativeOptions, NativeOutcome, PacketBounds,
    PacketGeometry,
};
#[cfg(all(
    feature = "native",
    target_arch = "x86_64",
    target_os = "linux"
))]
pub use self::native::{
    arena, dynptr, linux, maps, network, objects, perf, ring, skb, tail, xdp,
};
