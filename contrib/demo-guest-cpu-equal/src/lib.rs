//! One pure-compute loop that both toolchains are forced to lower the same way.
//!
//! `demo-guest-cpu-only` measures what the toolchains actually produce, and
//! the two of them do not produce the same thing: rustc/LLVM unrolls its loop
//! four times before Wasmtime ever sees it, while the polyasm backend emits
//! one copy and leaves a call to `<u64>::wrapping_add` in the body. Part of any
//! gap measured on that guest is therefore the backends differing rather than
//! the engines differing.
//!
//! This guest exists to remove both differences so the remainder is the
//! engines alone. Two properties are forced, and both are verified against the
//! emitted artifacts rather than assumed:
//!
//! * The trip count is re-read volatile in the loop header, so neither
//!   backend can fold it and neither can unroll against a bound that may
//!   change between iterations.
//! * The body uses operators only. `wrapping_add` is a call the polyasm
//!   backend does not inline, and this profile disables overflow checks, so
//!   `+` and `^` lower to one instruction each with nothing to outline.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use wasm_direct_core::{export, result::Result};

/// The measured trip count, read rather than folded.
///
/// A `static` read through `read_volatile` is opaque to constant folding on
/// every backend, which is what stops one of them from unrolling against a
/// bound the other could not see.
static ROUNDS: u64 = 1 << 24;

/// Folds a runtime-bounded number of additions and discards the sum.
///
/// The body is deliberately spelled with operators: every step is one
/// arithmetic instruction on both targets, so a per-iteration cost difference
/// is the engine's and not the backend's.
#[export(namespace = "cpu", name = "equal")]
pub async fn equal() -> Result<()> {
    let mut acc = 0_u64;
    let mut i = 0_u64;
    // SAFETY: `ROUNDS` is a live `u64` for the whole program, so a volatile
    // read of it is well aligned and in bounds.
    //
    // The bound is re-read inside the header rather than hoisted, and that is
    // the whole trick. Reading it once still lets LLVM unroll four times and
    // add a remainder loop, which is exactly what it did: the first version of
    // this guest lowered to a four-copy body and a one-copy epilogue while the
    // polyasm backend emitted one copy, leaving the two inputs as unequal as
    // the guest this one exists to replace. A bound that may change between
    // iterations cannot be unrolled against by either backend.
    while i < unsafe { core::ptr::read_volatile(&raw const ROUNDS) } {
        acc = acc + (i ^ (acc >> 7));
        i = i + 1;
    }
    core::hint::black_box(acc);
    Ok(())
}
