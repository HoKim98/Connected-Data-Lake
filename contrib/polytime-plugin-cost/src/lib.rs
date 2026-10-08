//! The check that prices what a body does.
//!
//! Reached through [`::polytime_core::plugin::Guard`] like every other check,
//! and kept out of every benchmark: a measurement that carries a price
//! measures the price. Benchmark targets, `benches/` and
//! `benchmarks/progressing` stay clear of this crate in every form and behind
//! every feature, so a build that runs for a number reaches it nowhere.
//!
//! Pricing is one table and one ledger. [`CostClass`] is what an opcode from
//! the PolyASM registry is priced under, the board schedule's
//! [`::polyasm_format::board::InstructionClass`] wherever the two
//! taxonomies name the same work, [`CostOptions`] is what each class costs
//! and what a body spends at most, and [`CostPlugin`] is the running total
//! that admits a body while it is inside its budget and stops it once it
//! spends past it. Every number a price is read from is an option, so a
//! price is a decision the caller named, in plain sight.
//!
//! [`CostPlugin`] is a [`Plugin`] over every IR with the default
//! [`Plugin::transform`], so it is the `G` of a `polytime::Runtime` on its
//! own, and a runtime that wants this check beside another names the pair
//! through [`ChainPlugin`]. A runtime that runs unchecked names `()`, the
//! identity every boundary carries, so the identity keeps one home.

#![feature(const_trait_impl)]
#![feature(macro_attr)]
#![no_std]

extern crate alloc;
extern crate std;

pub mod class;
mod consts;
mod global;
pub mod options;
pub mod plugin;

pub use ::polytime_core::plugin::{
    ChainPlugin, Guard, Plugin, Stop, Stopped, Stretch, Touched,
};

pub use self::{
    class::CostClass,
    options::CostOptions,
    plugin::{CostCause, CostPlugin},
};
