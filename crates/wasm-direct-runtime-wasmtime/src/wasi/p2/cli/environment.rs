use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::environment::*;
use wasm_direct_plugin_sdk::Plugin;

use crate::state::State;

impl<P> Host for State<P>
where
    P: Plugin,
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
