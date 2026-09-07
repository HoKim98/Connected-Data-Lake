//! The check that prices what a body does.
//!
//! Reached through [`::polytime_core::plugin::Guard`] like every other check,
//! and never linked into a benchmark: a measurement that carries a price is
//! measuring the price. Nothing here may appear in a benchmark target, in
//! `benches/`, or in `benchmarks/progressing`, in any form and behind any
//! feature, a build that would run for a number must not be able to reach this
//! crate at all.
//!
//! Pricing is one table and one ledger. [`CostClass`] is what an opcode from
//! the PolyASM registry is priced under, [`CostOptions`] is what each class
//! costs and what a body may spend, and [`CostPlugin`] is the running total
//! that admits a body while it is inside its budget and refuses it once it is
//! not. Every number a price is read from is an option, so a price is a
//! decision the caller named rather than one this crate hid.
//!
//! A runtime that wants this check beside another names the pair through
//! [`::polytime_core::plugin::ChainPlugin`], and a runtime that wants no
//! check at all names [`::polytime_core::plugin::()`]: this crate
//! writes no no-op of its own.

#![feature(const_trait_impl)]
#![no_std]

extern crate alloc;
extern crate std;

pub mod class;
mod consts;
mod global;
pub mod options;
pub mod plugin;

pub use ::polytime_core::plugin::{
    ChainPlugin, Guard, Refusal, Refused, Stretch, Touched,
};

pub use self::{
    class::CostClass,
    options::CostOptions,
    plugin::{CostPlugin, CostRefusal},
};
