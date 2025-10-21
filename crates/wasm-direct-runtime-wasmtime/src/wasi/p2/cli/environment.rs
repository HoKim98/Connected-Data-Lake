use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::environment::*;

use crate::state::{State, StateMap};

impl<S> Host for State<S>
where
    S: StateMap,
{
    #[inline]
    fn get_environment(&mut self) -> Vec<(String, String)> {
        Default::default()
    }

    #[inline]
    fn get_arguments(&mut self) -> Vec<String> {
        Default::default()
    }

    #[inline]
    fn initial_cwd(&mut self) -> Option<String> {
        None
    }
}
