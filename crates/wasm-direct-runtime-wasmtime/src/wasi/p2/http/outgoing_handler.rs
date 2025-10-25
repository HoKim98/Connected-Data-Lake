use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::http::outgoing_handler::*;
use wasm_direct_plugin_sdk::Plugin;
use wasmtime::{Result, component::Resource};

use crate::{disabled, feature::Feature, state::State};

impl<P> Host for State<P>
where
    P: Plugin,
{
    fn handle(
        &mut self,
        _: Resource<OutgoingRequest>,
        _: Option<Resource<RequestOptions>>,
    ) -> Result<Result<Resource<FutureIncomingResponse>, ErrorCode>> {
        disabled!(Feature::WasiHttp)
    }
}
