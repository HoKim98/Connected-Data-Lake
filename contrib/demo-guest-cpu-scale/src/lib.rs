//! One pure-compute loop published at five trip counts.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use wasm_direct_core::{error::bail, export, result::Result};

static ROUNDS_00: u64 = 0;

static ROUNDS_22: u64 = 1 << 22;

static ROUNDS_24: u64 = 1 << 24;

static ROUNDS_26: u64 = 1 << 26;

static ROUNDS_28: u64 = 1 << 28;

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

#[inline(always)]
unsafe fn fold(bound: *const u64) -> Result<u64> {
    let mut acc = 0_u64;
    let mut i = 0_u64;
    // SAFETY: the caller guarantees `bound` is a live, aligned `u64`.
    while i < unsafe { core::ptr::read_volatile(bound) } {
        acc = acc + (i ^ (acc >> 7));
        i = i + 1;
    }
    // SAFETY: as above.
    let bound = unsafe { core::ptr::read_volatile(bound) };
    if i != bound {
        return fold_incomplete();
    }
    if bound != 0 && acc == 0 {
        return fold_empty();
    }
    Ok(acc)
}

#[export(namespace = "cpu", name = "scale00")]
pub async fn scale00() -> Result<()> {
    // SAFETY: `ROUNDS_00` is a live `u64` for the whole program.
    core::hint::black_box(unsafe { fold(&raw const ROUNDS_00) }?);
    Ok(())
}

#[export(namespace = "cpu", name = "scale22")]
pub async fn scale22() -> Result<()> {
    // SAFETY: `ROUNDS_22` is a live `u64` for the whole program.
    core::hint::black_box(unsafe { fold(&raw const ROUNDS_22) }?);
    Ok(())
}

#[export(namespace = "cpu", name = "scale24")]
pub async fn scale24() -> Result<()> {
    // SAFETY: `ROUNDS_24` is a live `u64` for the whole program.
    core::hint::black_box(unsafe { fold(&raw const ROUNDS_24) }?);
    Ok(())
}

#[export(namespace = "cpu", name = "scale26")]
pub async fn scale26() -> Result<()> {
    // SAFETY: `ROUNDS_26` is a live `u64` for the whole program.
    core::hint::black_box(unsafe { fold(&raw const ROUNDS_26) }?);
    Ok(())
}

#[export(namespace = "cpu", name = "scale28")]
pub async fn scale28() -> Result<()> {
    // SAFETY: `ROUNDS_28` is a live `u64` for the whole program.
    core::hint::black_box(unsafe { fold(&raw const ROUNDS_28) }?);
    Ok(())
}
