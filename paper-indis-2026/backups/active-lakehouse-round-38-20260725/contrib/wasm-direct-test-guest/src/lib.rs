#![allow(internal_features)]
#![feature(core_intrinsics)]
#![no_std]

extern crate alloc;
extern crate wasm_direct_core;

use alloc::boxed::Box;

#[unsafe(no_mangle)]
unsafe extern "C" fn new_box() -> *mut () {
    let boxed = Box::new("hello world");
    (&raw mut *Box::leak(boxed)).cast::<()>()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn consume_box(ptr: *mut ()) {
    let boxed = unsafe { Box::from_raw(ptr.cast::<&str>()) };
    assert_eq!(*boxed, "hello world");
}
