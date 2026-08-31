//! One pure-compute loop neither toolchain unrolls or outlines.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use wasm_direct_core::{error::bail, export, result::Result};

static ROUNDS: u64 = 1 << 24;

#[cold]
#[inline(never)]
fn fold_incomplete<T>() -> Result<T> {
    bail!(Other, "fold did not retire every iteration of its bound")
}

#[cold]
#[inline(never)]
fn fold_empty<T>() -> Result<T> {
    bail!(Other, "fold produced no value")
}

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
    // The computation has to be checkable from outside, or "it ran" and "it
    // was optimised away" are the same observation. `black_box` keeps the loop
    // alive but discards the answer, so nothing downstream distinguishes a
    // completed fold from one that exited early. The trip counter is that
    // check: it equals the bound only if every iteration retired.
    //
    // SAFETY: `ROUNDS` is a live `u64` for the whole program.
    let bound = unsafe { core::ptr::read_volatile(&raw const ROUNDS) };
    if i != bound {
        return fold_incomplete();
    }
    if acc == 0 {
        return fold_empty();
    }
    core::hint::black_box(acc);
    Ok(())
}
