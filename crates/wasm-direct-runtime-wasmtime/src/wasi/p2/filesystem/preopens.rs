use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::filesystem::preopens::*;
use wasm_direct_plugin_sdk::Plugin;
use wasmtime::component::Resource;

use crate::state::State;

impl<P> Host for State<P>
where
    P: Plugin,
{
    #[inline]
    fn get_directories(&mut self) -> Vec<(Resource<Descriptor>, String)> {
        Default::default()
    }
}
