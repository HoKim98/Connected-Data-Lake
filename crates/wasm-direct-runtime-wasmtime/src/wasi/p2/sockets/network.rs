use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::sockets::network::*;
use wasmtime::{Result, component::Resource};

use crate::{disabled, feature::Feature, state::State};

impl Host for State {
    fn network_error_code(&mut self, _: Resource<Error>) -> Result<Option<ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }
}

impl HostNetwork for State {
    fn drop(&mut self, _: Resource<Network>) -> Result<()> {
        disabled!(Feature::WasiSockets)
    }
}
