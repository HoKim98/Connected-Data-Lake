//! A bright central band whose edges fade to zero.

#![no_std]

#[cfg(feature = "std")]
extern crate std;

use wasm_direct_core as _;

pub fn polyasm_entry(horizontal: f32) -> f32 {
    4.0 * horizontal * (1.0 - horizontal)
}

#[cfg(target_abi = "polyasm")]
#[unsafe(no_mangle)]
pub fn prove_shader() {
    use polyasm::property::{Accelerator, arch, require_always};
    require_always::<Accelerator, arch::Gpu, _>(polyasm_entry);
}
