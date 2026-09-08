//! Increase one counter and return its previous value.

#![no_std]
#![cfg_attr(target_abi = "polyasm", feature(core_intrinsics))]

use core::sync::atomic::{AtomicU64, Ordering};
use wasm_direct_core as _;

#[inline(always)]
pub fn increment(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::SeqCst)
}

/// Publish the same operation as this module's PolyASM entry point.
#[cfg(target_abi = "polyasm")]
#[inline(always)]
pub fn polyasm_entry(counter: &AtomicU64) -> u64 {
    // SAFETY: `AtomicU64::as_ptr` names the same live atomic cell borrowed by
    // this call, and the intrinsic preserves the public operation's ordering.
    unsafe {
        core::intrinsics::atomic_xadd::<
            u64,
            u64,
            { core::intrinsics::AtomicOrdering::SeqCst },
        >(counter.as_ptr(), 1)
    }
}

#[cfg(target_abi = "polyasm")]
#[unsafe(no_mangle)]
pub fn prove_increment() {
    use polyasm::property::{Verilog, arch, require_always};
    require_always::<Verilog, arch::Fpga, _>(increment);
}
