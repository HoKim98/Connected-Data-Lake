use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::terminal_output::*;
use wasmtime::{Result, component::Resource};

use crate::state::State;

impl Host for State {}

impl HostTerminalOutput for State {
    fn drop(&mut self, _: Resource<TerminalOutput>) -> Result<()> {
        Ok(())
    }
}
