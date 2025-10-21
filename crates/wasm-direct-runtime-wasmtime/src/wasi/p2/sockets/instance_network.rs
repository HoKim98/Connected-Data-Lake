use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::sockets::instance_network::*;
use wasmtime::{Result, component::Resource};

use crate::{
    disabled,
    feature::Feature,
    state::{State, StateMap},
};

impl<S> Host for State<S>
where
    S: StateMap,
{
    fn instance_network(&mut self) -> Result<Resource<Network>> {
        disabled!(Feature::WasiSockets)
    }
}
