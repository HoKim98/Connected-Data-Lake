use wasm_direct_async_runtime::fd;
use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::stdin::*;
use wasmtime::component::Resource;

use crate::{core::filesystem::FileMode, state::State};

impl Host for State {
    #[inline]
    fn get_stdin(&mut self) -> Resource<InputStream> {
        let fd = fd::STDIN_FILENO;
        let mode = FileMode::read_only();
        self.core.filesystem.insert_pipe_persistent(fd, mode)
    }
}
