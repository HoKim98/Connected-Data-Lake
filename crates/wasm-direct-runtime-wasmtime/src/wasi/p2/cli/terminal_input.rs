use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::terminal_input::*;
use wasm_direct_plugin_sdk::Plugin;
use wasmtime::{Result, component::Resource};

use crate::state::State;

impl<P> Host for State<P> where P: Plugin {}

impl<P> HostTerminalInput for State<P>
where
    P: Plugin,
{
    fn drop(&mut self, _: Resource<TerminalInput>) -> Result<()> {
        Ok(())
    }
}
