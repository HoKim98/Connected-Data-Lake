//! Pulley: the interpreting execution environment.
//!
//! A [`Backend`] abstracts *how* a body is reached, and this one reaches it by
//! stepping. It emits nothing, so it names no
//! [`::polytime_core::machine::Machine`] and carries no hardware dependency,
//! the difference between this crate and the compiling backends is the whole of
//! the interpret-versus-compile axis.
//!
//! What a body is shaped into before it is stepped belongs to
//! `polytime-analysis`, which every backend shares: the step form, the
//! passes and the scenarios name no machine, so they are no more this crate's
//! than anyone's. What is this crate's is [`interpret`], which reads one step
//! at a time and performs it.
//!
//! # Nothing here is ever benchmarked
//!
//! Pulley is not a fast target and this crate is not an attempt at one. It
//! exists to show that [`Backend`] can express stepping as well as it expresses
//! compiling, which is a question about expressiveness and correctness and not
//! about speed. So there is no bench target here, no `benches` directory, no
//! criterion, and nothing in this crate can be linked into one: timing an
//! interpreted lane beside a compiled lane measures the interpreter, and
//! reports that measurement under the name of whatever else is being compared.
//! Every test here asserts on what stepping did, a register, a cell of memory,
//! a landing, a count of steps taken. None of them reads a clock.
//!
//! The crate names `std` for exactly one reason: the tuning policy is a
//! `clap` struct, as every tuning policy in this tree is, and `clap`'s derive
//! spells `std` paths. Nothing outside [`options`] touches it.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

#![no_std]

extern crate alloc;
extern crate std;

pub mod backend;
mod consts;
mod global;
pub mod interpret;
pub mod options;

pub use ::polytime_core::{
    Result,
    backend::{Backend, Reacher},
};

pub use self::{
    backend::PulleyBackend,
    interpret::{Host, Interpreter, SilentHost, Status},
    options::PulleyOptions,
};
