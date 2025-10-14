use wasm_direct_async_runtime::fd;
use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::cli::stdout::*;
use wasmtime::component::Resource;

use crate::{core::filesystem::FileMode, state::State};

impl Host for State {
    #[inline]
    fn get_stdout(&mut self) -> Resource<OutputStream> {
        let fd = fd::STDERR_FILENO; // NOTE: stdout is reserved
        let mode = FileMode::write_only();
        self.core.filesystem.insert_pipe_persistent(fd, mode)
    }
}
