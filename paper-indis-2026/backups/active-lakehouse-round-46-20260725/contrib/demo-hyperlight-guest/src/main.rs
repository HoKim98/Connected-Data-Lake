#![no_std]
#![no_main]
extern crate alloc;

use alloc::vec::Vec;
use hyperlight_common::flatbuffer_wrappers::function_call::FunctionCall;
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;

use hyperlight_guest::bail;
use hyperlight_guest::error::Result;
use hyperlight_guest_bin::{guest_function, host_function};

#[host_function("wasm-direct::add")]
fn add(a: i32, b: i32) -> Result<i32>;

#[guest_function("wasm-direct::add-guest")]
fn add_guest(a: i32, b: i32) -> Result<i32> {
    let result = add(a, b)?;
    Ok(result)
}

#[unsafe(no_mangle)]
pub extern "C" fn hyperlight_main() {
    // any initialization code goes here
}

#[unsafe(no_mangle)]
pub fn guest_dispatch_function(function_call: FunctionCall) -> Result<Vec<u8>> {
    let function_name = function_call.function_name;
    bail!(ErrorCode::GuestFunctionNotFound => "{function_name}");
}
