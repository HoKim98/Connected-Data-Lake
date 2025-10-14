use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::exit::*;
use wasmtime::Result;

use crate::{disabled, feature::Feature, state::State};

impl Host for State {
    fn exit(&mut self, _: Result<(), ()>) -> Result<()> {
        disabled!(Feature::WasiCli)
    }

    fn exit_with_code(&mut self, _: u8) -> Result<()> {
        disabled!(Feature::WasiCli)
    }
}
