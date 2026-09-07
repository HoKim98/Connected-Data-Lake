//! This fixture must fail because the constant body takes two cycles, not one.

#![no_main]
#![no_std]

mod support;

use polyasm::property::{arch, bind_static_clock};

#[inline(never)]
fn constant() -> u32 {
    42_u32
}

/// Instantiates the deliberately forged schedule.
#[unsafe(no_mangle)]
pub extern "C" fn reject_clock() -> u32 {
    let _ = bind_static_clock::<arch::XilinxZynq7000At100Mhz, _, 1>(constant);
    0_u32
}
