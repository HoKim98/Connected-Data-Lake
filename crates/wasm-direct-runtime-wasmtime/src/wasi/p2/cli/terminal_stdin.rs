use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::terminal_stdin::*;
use wasmtime::component::Resource;

use crate::state::State;

impl Host for State {
    #[inline]
    fn get_terminal_stdin(&mut self) -> Option<Resource<TerminalInput>> {
        let rep = 0;
        Some(Resource::new_own(rep))
    }
}
