use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::sockets::udp_create_socket::*;
use wasm_direct_plugin_sdk::Plugin;
use wasmtime::{Result, component::Resource};

use crate::{disabled, feature::Feature, state::State};

impl<P> Host for State<P>
where
    P: Plugin,
{
    fn create_udp_socket(
        &mut self,
        _: IpAddressFamily,
    ) -> Result<Result<Resource<UdpSocket>, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }
}
