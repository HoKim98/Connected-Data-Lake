use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::terminal_stderr::*;
use wasm_direct_plugin_sdk::Plugin;
use wasmtime::component::Resource;

use crate::state::State;

impl<P> Host for State<P>
where
    P: Plugin,
{
    #[inline]
    fn get_terminal_stderr(&mut self) -> Option<Resource<TerminalOutput>> {
        let rep = 0;
        Some(Resource::new_own(rep))
    }
}
