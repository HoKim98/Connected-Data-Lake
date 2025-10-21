use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::http::outgoing_handler::*;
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
    fn handle(
        &mut self,
        _: Resource<OutgoingRequest>,
        _: Option<Resource<RequestOptions>>,
    ) -> Result<Result<Resource<FutureIncomingResponse>, ErrorCode>> {
        disabled!(Feature::WasiHttp)
    }
}
