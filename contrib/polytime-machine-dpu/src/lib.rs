//! DPU machine: is the target `dpu`, under the Machine impl of
//! [`DpuMachine`].
//!
//! The machine a data-path unit is.
//!
//! A [`Machine`] is where a directive stops being a decision and becomes an
//! instruction. This one's metal is the Arm core of a data-processing unit
//! and its instructions are AArch64: [`DpuMachine`] implements `open`,
//! `close` and the whole `emit_*` family by writing the assembly each
//! directive asks for, and writes one table afterwards that an indirect call
//! reads.
//!
//! # It is one target among several
//!
//! A record is placed on a machine, rather than a program. What this machine
//! needs at the seam is unlike anything the others need, and it needs stating
//! rather than inventing:
//!
//! * A body here is **triggered**. Something has to arrange that a descriptor
//!   arriving on a queue runs this record, and that arrangement is made by
//!   whatever loads the image, rather than by a directive.
//! * A body here reads host memory through a window the driver **registered**
//!   for the bus. A caller crossing into this machine has to hand it the base
//!   of that window, in the register this convention reserves, and an address
//!   outside it is unreachable rather than merely slow.
//! * A call **out** of this machine is a bus crossing, and a record that makes
//!   one has to be a work's `poll` ([`::polyasm_format::work::Role::Poll`]). It
//!   returns rather than blocking, so the unit runs another of its threads
//!   while the doorbell is answered, and it is entered again. That is why
//!   [`Emitter::emit_CallIndirectHost`] and every host-runtime role end with an
//!   error here rather than spelled as calls: the format already fixes how a
//!   record ends and resumes, and a second convention beside it would be an
//!   invention.
//!
//! See [`machine`] for the four places the trait and this device disagree.
//!
//! Each native record invocation reserves 128 private 64-bit slots with
//! independent initialized words. Its 2,048-byte private area and 32-byte
//! native header are separate from the configured guest frame. `Ret` restores
//! the caller's private-area base; an undefined restore traps with `BRK`.
//!
//! # It allocates nothing
//!
//! Every buffer is a const-generic array or a slice the caller lends. There
//! is no `extern crate alloc` here.
//!
//! The crate does name `std`, and for one reason: the policy is a `clap`
//! struct, as every policy in this tree is. Nothing outside [`options`]
//! touches it.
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

extern crate std;

mod consts;
mod emit;
mod float;
mod machine;
mod options;
mod select;
mod sink;
mod vector;

// `wasm-direct`'s machine route allocates registers against the DPU's own
// register map, and `examples/tensor` offers this machine to a placement:
// both read these here.
pub use self::{
    consts::{ALLOCATED_REGISTERS, ARGUMENT_REGISTERS, KERNEL_CALLS},
    machine::DpuMachine,
    options::DpuMachineOptions,
};
