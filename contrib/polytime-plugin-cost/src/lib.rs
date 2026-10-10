//! Cost plugin: checks and rewrites PolyASM IR, under the Plugin impl of
//! [`CostPlugin`].
//!
//! The check that prices what a body does.
//!
//! Reached through [`::polytime_core::plugin::Guard`] like every other check.
//! A measurement that carries a price measures the price, so a timed lane runs
//! unpriced, and a benchmark prices its program ahead of every timed lane and
//! reports the price beside the timings.
//!
//! Pricing is one table and one ledger. A cost class is what an opcode from
//! the PolyASM registry is priced under, the board schedule's
//! [`::polyasm_format::board::InstructionClass`] wherever the two
//! taxonomies name the same work, the prices are what each class costs and
//! what a body spends at most, and [`CostPlugin`] holds both: the prices as
//! its settings and the running total that admits a body while it is inside
//! its budget and stops it once it spends past it. Every number a price is
//! read from is a setting of [`CostPlugin`], so a price is a decision the
//! caller named, in plain sight.
//!
//! [`CostPlugin`] is a [`::polytime_core::plugin::Plugin`] over every IR with
//! the default transform, so it is the `G` of a `polytime::Runtime` on its
//! own, and a runtime that wants this check beside another names the pair
//! through [`::polytime_core::plugin::ChainPlugin`]. A runtime that runs
//! unchecked names `()`, the identity `polytime_core` defines once for every
//! boundary.

#![feature(const_trait_impl)]
#![feature(macro_attr)]
#![no_std]

extern crate alloc;
extern crate std;

mod class;
mod consts;
mod global;
mod options;
mod plugin;

pub use self::plugin::CostPlugin;
