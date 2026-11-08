//! An atomic counter rising by one and answering the value its increment
//! reads.

#![feature(type_alias_impl_trait)]
#![no_std]

use core::{
    hint::black_box,
    sync::atomic::{AtomicU64, Ordering},
};

use polyasm::{BoundedLoops, require_always};
use wasm_direct_core::{export, result::Result};

/// Adds one to the counter and answers the value the addition reads.
#[inline(always)]
pub fn increment(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::SeqCst)
}

/// Publishes the increment as this crate's PolyASM entry point.
pub fn polyasm_entry(counter: &AtomicU64) -> u64 {
    increment(counter)
}

/// `polyasm/atomic`: the value the entry reads from a counter at 41; the
/// compiler keeps the entry as a record whose every loop ends.
#[export(namespace = "polyasm")]
pub async fn atomic() -> Result<u64> {
    require_always::<BoundedLoops, _>(polyasm_entry);
    Ok(polyasm_entry(&AtomicU64::new(black_box(41))))
}
