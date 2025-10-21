use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::terminal_input::*;
use wasmtime::{Result, component::Resource};

use crate::state::{State, StateMap};

impl<S> Host for State<S> where S: StateMap {}

impl<S> HostTerminalInput for State<S>
where
    S: StateMap,
{
    fn drop(&mut self, _: Resource<TerminalInput>) -> Result<()> {
        Ok(())
    }
}
