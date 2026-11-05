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

use core::cell::Cell;
use wasm_direct_core::clap;

use self::{options::CostOptions, plugin::CostCause};

/// The check that prices what one body does.
///
/// Every price is a setting, a field read through the `clap` derive (each
/// with a long flag, an environment variable and a default) or through
/// [`Default`]; the ledger beside the prices starts empty in both.
#[derive(Clone, Debug, Default, clap::Parser)]
#[command(name = "polytime-plugin-cost")]
pub struct CostPlugin {
    /// Every price one body is charged, and the budget it is charged against.
    #[command(flatten)]
    options: CostOptions,

    /// The record being priced.
    #[arg(skip)]
    record: Cell<u32>,

    /// The first thing the body being priced went wrong on.
    #[arg(skip)]
    cause: Cell<Option<CostCause>>,

    /// What the body being priced has spent so far.
    #[arg(skip)]
    spent: Cell<u64>,
}
