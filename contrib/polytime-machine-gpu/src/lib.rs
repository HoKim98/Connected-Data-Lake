//! GPU machine: is the target `gpu`, under the Machine impl of
//! [`GpuMachine`].
//!
//! The machine a GPU is.
//!
//! A [`Machine`] is where a directive stops being a decision and becomes an
//! instruction. This one's metal is a streaming multiprocessor and its
//! instructions are PTX: [`GpuMachine`] implements `open`, `close` and the
//! whole `emit_*` family by writing the PTX each directive asks for, and
//! writes one `.entry` afterwards that a launch reaches.
//!
//! # It is one target among several
//!
//! A record is placed on a machine, rather than a program. This machine emits
//! the records it is given and nothing else, so a guest whose other records
//! went to the kernel, to a design or to a fallback still works. What it needs
//! at that seam is a *launch*: a caller outside the GPU launches the entry,
//! while emitted device records call one another. A launch is
//! asynchronous, has a geometry, and completes rather than returns.
//! So a caller crossing into this machine crosses through the entry
//! this crate writes, handing it a memory window and a record ordinal, and
//! waits for the launch rather than for a return.
//!
//! Stage integer entry arguments through
//! [`::polytime_core::environment::Environment::registers`] before
//! `emit_entry`: finalization embeds those values into each lane's state.
//! Guest offsets remain relative to the kernel's memory parameter. Direct
//! calls share integer and floating register state, publish callee clobbers,
//! and return R0. Typed calls snapshot their named arguments into the leading
//! integer registers before entering the callee. Frames and private slots
//! remain local to each invocation, including recursive invocations.
//! Resolve a guest record with [`GpuMachine::entry_ordinal`] after
//! finalization. The kernel traps on ordinals outside its emitted record table.
//!
//! Crossing back out stays closed while the kernel runs, which is why
//! [`Emitter::emit_EpipeRunHost`] and each runtime-work row end with an error
//! here. A record that must reach the host is a work's `poll`
//! ([`::polyasm_format::work::Role::Poll`]): it returns, and a launch enters
//! it again. Nothing in this crate invents a second way for a record to end
//! and resume, because the format already has one.
//!
//! # Storage
//!
//! Emission buffers are const-generic arrays or slices the caller lends.
//! Policy strings and control-flow frame constraints use `alloc`.
//! Command-line parsing is an optional `clap`
//! feature; default emission uses only `core`, `alloc` and core builtins.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Every span goes through [`::wasm_direct_core::tracing`], which the
//! `tracing` feature of `wasm-direct-core` switches on.

#![expect(
    internal_features,
    reason = "`rustc_attrs` gives the declarative macros of this crate the \
              mixed-site hygiene that keeps the names of their items at the \
              call site"
)]
#![feature(const_trait_impl)]
#![feature(decl_macro)]
#![feature(macro_attr)]
#![feature(rustc_attrs)]
#![no_std]

extern crate alloc;
#[cfg(feature = "clap")]
extern crate std;

mod arch;
mod consts;
mod options;
use arch::ptx::{emit, float, machine, select, sink};

pub use self::{machine::GpuMachine, options::GpuMachineOptions};
