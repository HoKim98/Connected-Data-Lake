use wasm_direct_bindgen_abi_wasmtime::bindings::core::error::*;
use wasm_direct_plugin_sdk::Plugin;

use crate::state::State;

impl<P> Host for State<P> where P: Plugin {}
