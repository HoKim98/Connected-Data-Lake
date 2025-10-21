use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::sockets::ip_name_lookup::*;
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
    fn resolve_addresses(
        &mut self,
        _: Resource<Network>,
        _: String,
    ) -> Result<Result<Resource<ResolveAddressStream>, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }
}

impl<S> HostResolveAddressStream for State<S>
where
    S: StateMap,
{
    fn resolve_next_address(
        &mut self,
        _: Resource<ResolveAddressStream>,
    ) -> Result<Result<Option<IpAddress>, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn subscribe(&mut self, _: Resource<ResolveAddressStream>) -> Result<Resource<Pollable>> {
        disabled!(Feature::WasiSockets)
    }

    fn drop(&mut self, _: Resource<ResolveAddressStream>) -> Result<()> {
        disabled!(Feature::WasiSockets)
    }
}
