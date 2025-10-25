use std::time::{SystemTime, UNIX_EPOCH};

use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::clocks::wall_clock::*;
use wasm_direct_plugin_sdk::Plugin;

use crate::state::State;

impl<P> Host for State<P>
where
    P: Plugin,
{
    fn now(&mut self) -> Datetime {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|duration| Datetime {
                seconds: duration.as_secs(),
                nanoseconds: duration.subsec_nanos(),
            })
            .unwrap_or(Datetime {
                seconds: 0,
                nanoseconds: 0,
            })
    }

    fn resolution(&mut self) -> Datetime {
        todo!()
    }
}
