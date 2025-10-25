use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::exit::*;
use wasm_direct_plugin_sdk::Plugin;
use wasmtime::Result;

use crate::{disabled, feature::Feature, state::State};

impl<P> Host for State<P>
where
    P: Plugin,
{
    fn exit(&mut self, _: Result<(), ()>) -> Result<()> {
        disabled!(Feature::WasiCli)
    }

    fn exit_with_code(&mut self, _: u8) -> Result<()> {
        disabled!(Feature::WasiCli)
    }
}
