#![allow(incomplete_features)]
#![feature(async_drop)]
#![no_std]
#![no_main]

use wasm_direct_jit::translate;

#[unsafe(export_name = "main")]
extern "C" fn start(
    _argc: i32,
    _argv: *const *const u8,
    _envp: *const *const u8,
) -> i32 {
    ::wasm_direct_core::entrypoint(|| {
        translate();
        0
    })
}

#[cfg(miri)]
#[unsafe(no_mangle)]
fn miri_start(argc: isize, argv: *const *const u8) -> isize {
    let argc = argc as _;
    let envp = ::core::ptr::null();
    start(argc, argv, envp) as _
}
