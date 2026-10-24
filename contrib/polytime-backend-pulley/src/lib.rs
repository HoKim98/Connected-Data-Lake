//! Pulley backend: defines the form the target takes, Pulley bytecode, under
//! the Backend impl of [`PulleyBackend`].
//!
//! Pulley: the interpreting execution environment.
//!
//! A [`Backend`] abstracts *how* a body is reached, and this one reaches it by
//! stepping. It emits zero instructions, so it names zero
//! [`::polytime_core::machine::Machine`]s and carries zero hardware
//! dependencies: the difference between this crate and the compiling
//! backends is the whole of the interpret-versus-compile axis.
//!
//! The form is Pulley bytecode. A frontend that carries PolyASM IR through
//! Cranelift's Pulley ISA writes the container's Pulley section, and a reach
//! that enters a record steps that record's bytecode on Pulley's own
//! interpreter, over the environment of the machine it is handed: the
//! machine's linear memory is the guest memory, its registers are the
//! register file every function reads and writes, and a host call reaches
//! the machine's environment.
//!
//! What a body is shaped into before it is admitted belongs to
//! [`::polytime_backend_jit::analysis`], which every backend shares: the step
//! form and the passes are machine-neutral. Stepping a body is
//! `polytime-backend-interpret`'s form, reached through its own `Backend`
//! impl and `polytime::Runtime`.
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
//! `clap` argument group on [`PulleyBackend`] itself, as every tuning policy
//! in this tree is, and `clap`'s derive spells `std` paths.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Every message goes through `::wasm_direct_core::tracing`.

#![feature(macro_attr)]
#![no_std]

extern crate alloc;
extern crate std;

mod backend;
mod consts;
mod global;
mod step;

pub use self::backend::PulleyBackend;
