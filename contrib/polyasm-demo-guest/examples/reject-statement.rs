//! This fixture must fail at the exact floating-point statement expression.

#![no_main]
#![no_std]

mod support;

use polyasm::property::{EBPF, arch, require_statement};

/// Instantiates the deliberately invalid statement proof.
#[unsafe(no_mangle)]
pub extern "C" fn reject_statement() -> u32 {
    let _ = require_statement::<EBPF, arch::Ebpf, _>(1.25_f32 + 2.5_f32);
    0_u32
}
