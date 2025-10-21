use std::time::{SystemTime, UNIX_EPOCH};

use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::clocks::monotonic_clock::*;
use wasmtime::component::Resource;

use crate::state::{State, StateMap};

impl<S> Host for State<S>
where
    S: StateMap,
{
    fn now(&mut self) -> Duration {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| duration.as_nanos().try_into().ok())
            .unwrap_or_default()
    }

    fn resolution(&mut self) -> Duration {
        todo!()
    }

    fn subscribe_instant(&mut self, _: Duration) -> Resource<Pollable> {
        todo!()
    }

    fn subscribe_duration(&mut self, _: Duration) -> Resource<Pollable> {
        todo!()
    }
}
