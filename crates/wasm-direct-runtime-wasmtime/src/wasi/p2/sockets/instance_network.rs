use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::sockets::instance_network::*;
use wasm_direct_plugin_sdk::Plugin;
use wasmtime::{Result, component::Resource};

use crate::{disabled, feature::Feature, state::State};

impl<P> Host for State<P>
where
    P: Plugin,
{
    fn instance_network(&mut self) -> Result<Resource<Network>> {
        disabled!(Feature::WasiSockets)
    }
}
