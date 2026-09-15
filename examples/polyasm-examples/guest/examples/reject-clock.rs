//! This fixture must fail because the constant body takes two cycles, not one.

#![no_main]
#![no_std]

mod support;

#[cfg(not(feature = "std"))]
use polyasm::property::{arch, bind_static_clock};

#[cfg(not(feature = "std"))]
#[inline(never)]
fn constant() -> u32 {
    42_u32
}

/// Instantiates the deliberately forged schedule.
#[unsafe(no_mangle)]
pub extern "C" fn reject_clock() -> u32 {
    #[cfg(not(feature = "std"))]
    let _ = bind_static_clock::<arch::XilinxZynq7000At100Mhz, _, 1>(constant);
    0_u32
}
