use wasm_direct_async_runtime::fd;
use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::stdout::*;
use wasm_direct_plugin_sdk::{Plugin, fs::file::BuiltinFileMode};
use wasmtime::component::Resource;

use crate::state::State;

impl<P> Host for State<P>
where
    P: Plugin,
{
    #[inline]
    fn get_stdout(&mut self) -> Resource<OutputStream> {
        let fd = fd::STDERR_FILENO; // NOTE: stdout is reserved
        let mode = BuiltinFileMode::write_only();
        self.core.filesystem.insert_pipe_persistent(fd, mode)
    }
}
