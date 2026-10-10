//! An atomic counter rising by one and answering the value its increment
//! reads.

#![no_std]

use core::sync::atomic::{AtomicU64, Ordering};

use wasm_direct_core as _;

/// Adds one to the counter and answers the value the addition reads.
#[inline(always)]
pub fn increment(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::SeqCst)
}

/// Publishes the increment as this crate's PolyASM entry point.
pub fn polyasm_entry(counter: &AtomicU64) -> u64 {
    increment(counter)
}
