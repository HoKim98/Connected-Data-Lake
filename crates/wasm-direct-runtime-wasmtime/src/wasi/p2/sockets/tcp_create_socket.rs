use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::sockets::tcp_create_socket::*;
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
    fn create_tcp_socket(
        &mut self,
        _: IpAddressFamily,
    ) -> Result<Result<Resource<TcpSocket>, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }
}
