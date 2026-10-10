//! The machine this host itself is. A machine is the target: this crate is
//! the x86-64, aarch64 and riscv64 host target, and its Machine impl is the
//! target a frontend carries PolyASM IR to, in the form a backend defines.
//!
//! Every hardware dependency lives in a `polytime-machine-*` crate and is
//! reached through [`::polytime_core::machine::Machine`], so the layers above
//! name only the machine and leave the hardware to it.
//!
//! [`arch`] is that boundary answered by the processor this process runs on.
//! It holds the alphabet: the operand byte, the prefixes, the register
//! numbering, the byte order a store leaves behind. A register is an
//! [`arch::x86_64::Register`] value whose number stays inside the type that
//! carries it.
//!
//! Each architecture's emitter implements
//! [`::polytime_core::machine::Emitter`] and answers every registry row under
//! its own name. A body that reads a row rather than a chip stays outside
//! [`arch`]; [`record`] holds those answers. A landing is a step of a record,
//! the registers a body enters with are a choice about a body, and the hole a
//! forward jump leaves takes the same fill whatever writes the bytes, so an
//! architecture added beside [`arch::x86_64`] inherits all three.
//!
//! The guest's running state lives here too: [`value`] carries the widths its
//! registers take, and [`sys::linux`] holds the host's own environment, the
//! half of `trait Machine<P>: Environment` this machine owns. [`options`]
//! spells every tuning decision once, as a `clap` struct with a long name, an
//! environment variable and a default.
//!
//! # `const_convert`
//!
//! Every number this crate holds is held at the width that names it: a
//! register file is thirty-two names wide and a name fits a byte, while the
//! bytes that file occupies are a length. Those two widths meet inside
//! `const fn`, where a conversion has to be const-callable. With this feature
//! [`From`] carries the widenings that always succeed and [`TryFrom`] answers
//! the narrowings at compile time, where a narrowing that overflows stops the
//! build before it reaches a guest.

#![feature(const_convert)]
#![feature(const_trait_impl)]
#![feature(decl_macro)]
#![feature(macro_attr)]
#![feature(macro_metavar_expr_concat)]
#![feature(thread_local)]
#![no_std]

extern crate alloc;
extern crate std;

mod arch;
pub mod consts;
pub mod executable;
pub mod file;
pub mod fixed;
pub mod global;
#[cfg(feature = "kernels")]
pub mod kernels;
pub mod library;
pub mod native;
pub mod options;
pub mod portable;
mod private;
pub mod raw;
pub mod record;
pub mod sys;
pub mod syscall;
pub mod value;

pub use ::polytime_core::{
    Result,
    environment::Environment,
    machine::{Emitter, Machine},
};

cfg_select! {
    target_arch = "x86_64" => {
        /// The emitter of the architecture this process runs on.
        ///
        /// Every line of what it is stands under [`arch`], so the layers
        /// above name the native emitter and leave the chip to this alias.
        pub type NativeEmitter<'lent> = self::arch::x86_64::Emitter<'lent>;

        /// The machine of the architecture this process runs on.
        ///
        /// The same type as [`NativeEmitter`]: a machine is an emitter that
        /// has also been asked about a program, so the half that answers rows
        /// and the half that walks a record are one value.
        pub type NativeMachine<'lent> = self::arch::x86_64::Machine<'lent>;
    }
    target_arch = "aarch64" => {
        /// The emitter of the architecture this process runs on.
        pub type NativeEmitter<'lent> = self::arch::aarch64::Emitter<'lent>;

        /// The machine of the architecture this process runs on.
        pub type NativeMachine<'lent> = self::arch::aarch64::Machine<'lent>;
    }
    target_arch = "riscv64" => {
        /// The emitter of the architecture this process runs on.
        pub type NativeEmitter<'lent> = self::arch::riscv64::Emitter<'lent>;

        /// The machine of the architecture this process runs on.
        pub type NativeMachine<'lent> = self::arch::riscv64::Machine<'lent>;
    }
    _ => {}
}

pub use self::{
    file::Region,
    library::{
        elementary_symbol_prefix, host_call_symbol_prefix,
        linear_memory_base_symbol, operator_symbol_prefix,
    },
    native::{
        NativeDataBindings, NativeEntryStub, NativeIndirectStub,
        NativeMachineInput, NativeMachineOutput, NativeManifestLengthStub,
        NativeManifestPointerStub, NativeRecordStub, NativeStub, NativeStubAbi,
        NativeStubRelocation, NativeStubTarget, NativeTrapStub,
    },
    options::{HostMachineOptions, NativeMachineOptions},
    portable::{
        hostcall::{PortableHost, UnsupportedPortableHost},
        memory::PortableGuestMemory,
    },
    record::{Kind, Transfer, Waiting},
    syscall::{Host, SyscallBuffer, SyscallRequest},
};
