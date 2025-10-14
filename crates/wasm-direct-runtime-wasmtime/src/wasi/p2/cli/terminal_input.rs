use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::terminal_input::*;
use wasmtime::{Result, component::Resource};

use crate::state::State;

impl Host for State {}

impl HostTerminalInput for State {
    fn drop(&mut self, _: Resource<TerminalInput>) -> Result<()> {
        Ok(())
    }
}
