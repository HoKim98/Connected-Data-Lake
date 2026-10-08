//! The machine this host itself is.
//!
//! Every hardware dependency lives in a `polytime-machine-*` crate and is
//! reached through [`::polytime_core::machine::Machine`], so nothing above
//! names the hardware it runs on.
//!
//! [`arch`] is that boundary answered by the processor this process runs on.
//! It is the alphabet and nothing else: the operand byte, the prefixes, the
//! register numbering, the byte order a store leaves behind. A register is
//! an [`arch::x86_64::Register`] and never a number, and the number cannot be
//! written down anywhere else because the type that carries it has no public
//! slot.
//!
//! What stands on the alphabet is the two emitters, and neither is written
//! yet. Each owes one implementation of
//! [`::polytime_core::machine::Emitter`], answering every registry row under
//! its own name with a body that spells that row and hands nothing to a body
//! shared with another row. A body that reads a row rather than a chip stays
//! outside [`arch`].
//!
//! [`record`] is where those stand. A landing is a step of a record, the
//! registers a body was entered with are a choice about a body, and the hole
//! a forward jump leaves is filled the same way whatever writes the bytes:
//! none of the three is a fact about silicon, so an architecture added
//! beside [`arch::x86_64`] inherits them rather than restating them.
//!
//! The guest's own running state lives here too: [`value`] carries the widths
//! its registers take, and [`linux`] and [`virtual_memory`] name the two the
//! host itself provides. They sit
//! in this crate because `DESIGN.md` settles the direction (`trait Machine<P>:
//! Environment`), so the environment a host guest runs in is this machine's
//! half, not a crate of its own above it.
//!
//! The other two are these. [`options`] is the one
//! place a tuning decision is spelled, as a `clap` struct with a long name,
//! an environment variable and a default.
//!
//! # Why `const_convert`
//!
//! Every number this crate holds is held at the width that names it: a
//! register file is thirty-two names wide and a name fits a byte, while the
//! bytes that file occupies are a length. Those two widths meet inside
//! `const fn`, where a conversion has to be const-callable, and without this
//! feature the only const-callable one is a cast. A cast does not say which
//! way it is going, so a widening and a truncation read the same and only one
//! of them is safe. With it, [`From`] carries the widenings that cannot fail
//! and [`TryFrom`] answers the narrowings that can, at compile time, where a
//! narrowing that would not fit stops the build instead of reaching a guest.

#![feature(const_convert)]
#![feature(const_trait_impl)]
#![feature(thread_local)]
#![no_std]

extern crate alloc;
extern crate std;

#[cfg(feature = "kernels")]
pub mod kernels;
pub mod consts;
pub mod global;

mod arch;
pub mod executable;
pub mod file;
pub mod fixed;
pub mod library;
pub mod native;
pub mod options;
pub mod portable;
mod private;
#[cfg(all(test, target_os = "linux"))]
mod qemu_tests;
pub mod record;
pub mod raw;
pub mod sys;
pub mod syscall;
pub mod value;

pub use ::polytime_core::{
    Result,
    environment::Environment,
    machine::{Emitter, Machine},
};

/// The emitter of the architecture this process runs on.
///
/// One line, and every line of what it is stands under [`arch`]. A second
/// architecture adds a module beside [`arch::x86_64`] and this alias follows
/// the `cfg` that names the target, so nothing above ever writes a chip's
/// name.
#[cfg(target_arch = "x86_64")]
pub type NativeEmitter<'lent> = self::arch::x86_64::Emitter<'lent>;

#[cfg(target_arch = "aarch64")]
pub type NativeEmitter<'lent> = self::arch::aarch64::Emitter<'lent>;

#[cfg(target_arch = "riscv64")]
pub type NativeEmitter<'lent> = self::arch::riscv64::Emitter<'lent>;

/// The machine of the architecture this process runs on.
///
/// One line beside [`NativeEmitter`], and the same type: a machine is an
/// emitter that has also been asked about a program, so the half that answers
/// rows and the half that walks a record are one value and not two. An alias
/// and never a wrapper — a type that held the emitter and forwarded to it
/// would be the delegation this tree removes, and it would answer a record
/// differently from the value it wrapped the moment either half gained a
/// method.
///
/// A second architecture adds a module beside [`arch::x86_64`] and this alias
/// follows the `cfg` that names the target, so nothing above ever writes a
/// chip's name.
#[cfg(target_arch = "x86_64")]
pub type NativeMachine<'lent> = self::arch::x86_64::Machine<'lent>;

#[cfg(target_arch = "aarch64")]
pub type NativeMachine<'lent> = self::arch::aarch64::Machine<'lent>;

#[cfg(target_arch = "riscv64")]
pub type NativeMachine<'lent> = self::arch::riscv64::Machine<'lent>;

pub use self::{
    file::Region,
    native::{
        NativeDataBindings, NativeEntryStub, NativeIndirectStub,
        NativeMachineInput, NativeMachineOutput, NativeManifestLengthStub,
        NativeManifestPointerStub, NativeRecordStub, NativeRefusalStub, NativeStub,
        NativeStubAbi, NativeStubRelocation, NativeStubTarget,
    },
    options::{HostMachineOptions, NativeMachineOptions},
    portable::{
        hostcall::{PortableHost, UnsupportedPortableHost},
        memory::PortableGuestMemory,
    },
    record::{Kind, Transfer, Waiting},
    syscall::{Host, SyscallBuffer, SyscallRequest},
};
