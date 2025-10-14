pub(crate) mod error;
pub(crate) mod poll;
mod streams;

use wasm_direct_bindgen_abi_wasmtime::bindings::{core, wasi::io::streams::StreamError};
use wasmtime::{Result, component::HasData};

#[derive(Debug, Default)]
pub(crate) struct Store {
    pub(crate) error: self::error::Store,
    pub(crate) poll: self::poll::Store,
}

impl HasData for Store {
    type Data<'a> = &'a mut Self;
}

impl Store {
    pub(super) fn clear(&mut self) {
        self.error.clear();
        self.poll.clear();
    }

    /// Create an wasi stream error.
    ///
    #[inline]
    fn stream_error<T, E>(&mut self, error: E) -> Result<Result<T, StreamError>>
    where
        E: Into<core::error::Error>,
    {
        self.error.insert_stream_error(error)
    }

    /// Create an wasi stream error.
    ///
    #[inline]
    fn stream_try<T, E>(&mut self, result: Result<T, E>) -> Result<Result<T, StreamError>>
    where
        E: Into<core::error::Error>,
    {
        match result {
            Ok(output) => Ok(Ok(output)),
            Err(error) => self.stream_error(error),
        }
    }
}
