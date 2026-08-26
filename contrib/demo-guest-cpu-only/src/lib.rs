//! One pure-compute loop, measured on whichever engine loaded this guest.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use wasm_direct_core::{export, result::Result};

/// The measured trip count, large enough to outrun one invocation's overhead.
const ROUNDS: u64 = 1 << 24;

/// Folds [`ROUNDS`] additions and discards the sum.
///
/// The guest reaches no host interface at all, so what an engine is measured
/// on here is its compute path alone.
#[export(namespace = "cpu", name = "only")]
pub async fn fold() -> Result<()> {
    let mut acc = 0_u64;
    let mut i = 0_u64;
    while i < ROUNDS {
        acc = acc.wrapping_add(i ^ (acc >> 7));
        i += 1;
    }
    core::hint::black_box(acc);
    Ok(())
}
