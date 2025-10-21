use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::filesystem::preopens::*;
use wasmtime::component::Resource;

use crate::state::{State, StateMap};

impl<S> Host for State<S>
where
    S: StateMap,
{
    #[inline]
    fn get_directories(&mut self) -> Vec<(Resource<Descriptor>, String)> {
        Default::default()
    }
}
