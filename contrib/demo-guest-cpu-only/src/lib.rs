//! One pure-compute loop. Loop integrity is checked on the emitted code
//! (`polytime disassemble`), not at runtime.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use wasm_direct_core::{export, result::Result};

const ROUNDS: u64 = 1 << 24;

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
