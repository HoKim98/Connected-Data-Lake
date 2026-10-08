//! An atomic counter rising by one and answering its previous value.

#![no_std]
#![cfg_attr(target_abi = "polyasm", feature(core_intrinsics))]

use core::sync::atomic::{AtomicU64, Ordering};

use wasm_direct_core as _;

/// Increments the counter and answers its previous value.
#[inline(always)]
pub fn increment(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::SeqCst)
}

/// Publishes the same operation as this crate's PolyASM entry point.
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

/// Requires the counter to compile for an FPGA on every path.
#[cfg(target_abi = "polyasm")]
pub fn require_increment() {
    use polyasm::property::{Verilog, arch, require_always};
    require_always::<Verilog, arch::Fpga, _>(increment);
}
