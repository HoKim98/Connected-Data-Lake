use wasm_direct_bindgen_abi_wasmtime::bindings::core::error::*;

use crate::state::{State, StateMap};

impl<S> Host for State<S> where S: StateMap {}
