use wasm_direct_async_runtime::fd;
use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::stdin::*;
use wasm_direct_fs_sdk::file::BuiltinFileMode;
use wasmtime::component::Resource;

use crate::state::{State, StateMap};

impl<S> Host for State<S>
where
    S: StateMap,
{
    #[inline]
    fn get_stdin(&mut self) -> Resource<InputStream> {
        let fd = fd::STDIN_FILENO;
        let mode = BuiltinFileMode::read_only();
        self.core.filesystem.insert_pipe_persistent(fd, mode)
    }
}
