//! Pulley: the interpreting execution environment.
//!
//! A [`Backend`] abstracts *how* a body is reached, and this one reaches it by
//! stepping. It emits zero instructions, so it names zero
//! [`::polytime_core::machine::Machine`]s and carries zero hardware
//! dependencies: the difference between this crate and the compiling
//! backends is the whole of the interpret-versus-compile axis.
//!
//! What a body is shaped into before it is stepped belongs to
//! [`::polytime_backend_jit::analysis`], which every backend shares: the step
//! form and the passes are machine-neutral. What is this crate's is
//! [`interpret`], which reads one step at a time and performs it through
//! `polytime-backend-interpret`'s stepper.
//!
//! # A correctness target
//!
//! Pulley exists to show that [`Backend`] expresses stepping as well as it
//! expresses compiling, which is a question about expressiveness and
//! correctness. So this crate carries zero bench targets, zero `benches`
//! directories and zero criterion links: timing an interpreted lane beside a
//! compiled lane measures the interpreter and reports that measurement under
//! the name of whatever else is being compared. What a run here answers is
//! what stepping did: a register, a cell of memory, a landing, a count of
//! steps taken.
//!
//! The crate names `std` for exactly one reason: the tuning policy is a
//! `clap` argument group, as every tuning policy in this tree is, and
//! `clap`'s derive spells `std` paths. [`options`] is the one module that
//! touches it.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Every message goes through `::wasm_direct_core::tracing`.

#![feature(macro_attr)]
#![no_std]

extern crate std;

pub mod backend;
mod global;
pub mod interpret;
pub mod options;

pub use ::polytime_core::{
    Result,
    backend::{Backend, Reacher},
};

pub use self::{
    backend::PulleyBackend,
    interpret::{Interpreter, InterpreterConfiguration, Status},
    options::PulleyOptions,
};
