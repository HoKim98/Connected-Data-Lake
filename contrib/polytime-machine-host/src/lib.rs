//! The machine this host itself is.
//!
//! Every hardware dependency lives in a `polytime-machine-*` crate and is
//! reached through [`::polytime_core::machine::Machine`], so nothing above
//! names the hardware it runs on.
//!
//! [`HostMachine`] is that boundary answered by the processor this process
//! runs on: a register file that is a fixed array, a linear memory
//! the caller lends, and a host call that writes its answer into the
//! caller's slice. Nothing the trait reaches allocates, so the same
//! implementation shape serves a machine with no heap at all.
//!
//! The crate carries three things beside the machine. [`step`] is what a
//! record becomes here: this host interprets PolyASM, so a lowering directive
//! becomes one entry of the flat step table an interpreting machine fetches
//! from, written into a caller's slice rather than onto a heap.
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

pub mod consts;
pub mod global;

pub mod encode;
pub mod file;
pub mod fixed;
::polyasm_format::polyasm_supported_host! { all()
    pub mod linux;
}
pub mod machine;
pub mod native;
pub mod options;
pub mod portable;
pub mod step;
pub mod syscall;
pub mod value;
::polyasm_format::polyasm_supported_host! { all()
    pub mod virtual_memory;
}

pub use ::polytime_core::{
    Result,
    environment::Environment,
    machine::{Emitter, Machine},
};

pub use self::{
    encode::{Assembler, Entry, Kind, Transfer},
    file::{HostRegister, Region},
    machine::HostMachine,
    native::NativeMachine,
    options::{HostMachineOptions, NativeMachineOptions},
    portable::{
        hostcall::{PortableHost, UnsupportedPortableHost},
        memory::PortableGuestMemory,
    },
    step::{Step, StepKind},
    syscall::{Host, SyscallBuffer, SyscallRequest},
};
