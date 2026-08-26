//! `demo-guest-cpu-equal`'s loop, published five times at five trip counts.
//!
//! A `wasm-direct run` is profiled whole, so every number it produces is a
//! startup floor plus a loop. The floor is not small -- about 3,180 page
//! faults are taken before the loop begins -- and a floor that is a large
//! share of the total compresses whatever the loop did into the noise. An
//! engine comparison read off such a number is measuring process startup and
//! reporting it as compute.
//!
//! This guest exists to split the two by measurement rather than by argument.
//! Every work below is byte-for-byte the body of `demo-guest-cpu-equal` and
//! differs from its neighbours in one thing only: the value of the static the
//! loop header re-reads. So one artifact, one process image, one load and one
//! instantiation serve all five, and the floor is not merely similar across
//! the cases, it is the same code doing the same thing. Subtracting the
//! zero-trip case from any other leaves the loop and nothing else, and the
//! slope across the remaining four says whether the total is proportional to
//! the trip count -- which is the test for whether the loop dominates.
//!
//! The two properties `demo-guest-cpu-equal` forces are forced here for the
//! same reason and verified the same way, against the emitted artifacts:
//!
//! * The trip count is re-read volatile in the loop header, so neither
//!   backend can fold it and neither can unroll against a bound that may
//!   change between iterations.
//! * The body uses operators only. `wrapping_add` is a call the polyasm
//!   backend does not inline, and this profile disables overflow checks, so
//!   `+` and `^` lower to one instruction each with nothing to outline.
//!
//! The names sort in ascending trip count, so a work's ordinal in the
//! module's own table is its position in this file. That matters for the
//! Polytime lane, which addresses a work by number and has no name to filter
//! on; the named engines are filtered by name regardless, so the two ways of
//! selecting a case agree rather than one inheriting the other's mapping.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use wasm_direct_core::{export, result::Result};

/// The zero-trip bound: the loop header runs once and exits.
static ROUNDS_00: u64 = 0;

/// A quarter of `demo-guest-cpu-equal`'s bound, squared away twice.
static ROUNDS_22: u64 = 1 << 22;

/// `demo-guest-cpu-equal`'s own bound, unchanged.
static ROUNDS_24: u64 = 1 << 24;

/// Four times `demo-guest-cpu-equal`'s bound.
static ROUNDS_26: u64 = 1 << 26;

/// Sixteen times `demo-guest-cpu-equal`'s bound.
static ROUNDS_28: u64 = 1 << 28;

/// Folds `bound` additions and discards the sum.
///
/// # Safety
///
/// `bound` must point at a live, aligned `u64` for the duration of the call.
///
/// The read is volatile and inside the header, which is the whole trick: a
/// bound that may change between iterations cannot be unrolled against by
/// either backend, and reading it once was measurably not enough -- LLVM
/// unrolled the first version of `demo-guest-cpu-equal` four times and added
/// a remainder loop while the polyasm backend emitted one copy.
#[inline(always)]
unsafe fn fold(bound: *const u64) -> u64 {
    let mut acc = 0_u64;
    let mut i = 0_u64;
    // SAFETY: the caller guarantees `bound` is a live, aligned `u64`.
    while i < unsafe { core::ptr::read_volatile(bound) } {
        acc = acc + (i ^ (acc >> 7));
        i = i + 1;
    }
    acc
}

/// The startup floor alone: no iteration of the loop body runs.
#[export(namespace = "cpu", name = "scale00")]
pub async fn scale00() -> Result<()> {
    // SAFETY: `ROUNDS_00` is a live `u64` for the whole program.
    core::hint::black_box(unsafe { fold(&raw const ROUNDS_00) });
    Ok(())
}

/// The floor plus 2^22 iterations.
#[export(namespace = "cpu", name = "scale22")]
pub async fn scale22() -> Result<()> {
    // SAFETY: `ROUNDS_22` is a live `u64` for the whole program.
    core::hint::black_box(unsafe { fold(&raw const ROUNDS_22) });
    Ok(())
}

/// The floor plus 2^24 iterations -- `demo-guest-cpu-equal`'s own case.
#[export(namespace = "cpu", name = "scale24")]
pub async fn scale24() -> Result<()> {
    // SAFETY: `ROUNDS_24` is a live `u64` for the whole program.
    core::hint::black_box(unsafe { fold(&raw const ROUNDS_24) });
    Ok(())
}

/// The floor plus 2^26 iterations.
#[export(namespace = "cpu", name = "scale26")]
pub async fn scale26() -> Result<()> {
    // SAFETY: `ROUNDS_26` is a live `u64` for the whole program.
    core::hint::black_box(unsafe { fold(&raw const ROUNDS_26) });
    Ok(())
}

/// The floor plus 2^28 iterations.
#[export(namespace = "cpu", name = "scale28")]
pub async fn scale28() -> Result<()> {
    // SAFETY: `ROUNDS_28` is a live `u64` for the whole program.
    core::hint::black_box(unsafe { fold(&raw const ROUNDS_28) });
    Ok(())
}
