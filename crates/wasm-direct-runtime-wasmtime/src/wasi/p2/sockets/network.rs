use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::sockets::network::*;
use wasm_direct_plugin_sdk::Plugin;
use wasmtime::{Result, component::Resource};

use crate::{disabled, feature::Feature, state::State};

impl<P> Host for State<P>
where
    P: Plugin,
{
    fn network_error_code(&mut self, _: Resource<Error>) -> Result<Option<ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }
}

impl<P> HostNetwork for State<P>
where
    P: Plugin,
{
    fn drop(&mut self, _: Resource<Network>) -> Result<()> {
        disabled!(Feature::WasiSockets)
    }
}
