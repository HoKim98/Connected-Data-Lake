#![cfg_attr(polyasm_target, no_main)]
#![cfg_attr(polyasm_target, no_std)]

#[cfg(polyasm_target)]
use polyasm::property::{Always, Current, Proof, StaticMemory, arch};

#[cfg(polyasm_target)]
#[allow(dead_code)]
fn require_polyasm_architecture()
where
    Proof<StaticMemory, Current>: Always<StaticMemory, arch::Polyasm>,
{
}

pub fn polyasm_entry() -> u32 {
    let a: u32 = if cfg!(polyasm_target) { 42 } else { 41 };
    let b = &a as *const _;
    unsafe { *b }
}

#[cfg(not(polyasm_target))]
fn main() {
    assert_eq!(polyasm_entry(), 41);
}
