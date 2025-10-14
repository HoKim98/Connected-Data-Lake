use std::ops;

use wasm_direct_bindgen_abi_wasmtime::bindings::{
    core,
    wasi::io::{error::*, streams::StreamError},
};
use wasmtime::{
    Result,
    component::{HasData, Resource},
};

use crate::types::Map;

#[derive(Debug, Default)]
pub(crate) struct Store(Map<Error, core::error::Error>);

impl ops::Deref for Store {
    type Target = Map<Error, core::error::Error>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl ops::DerefMut for Store {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl HasData for Store {
    type Data<'a> = &'a mut Self;
}

impl Host for Store {}

impl HostError for Store {
    fn to_debug_string(&mut self, self_: Resource<Error>) -> String {
        let error = self.0.get(&self_);
        error.to_string()
    }

    fn drop(&mut self, rep: Resource<Error>) -> Result<()> {
        self.0.remove_drop(rep)
    }
}

impl Store {
    #[inline]
    pub(super) fn clear(&mut self) {
        self.0.clear()
    }

    // #[inline]
    // pub(crate) fn get(&self, rep: &Resource<Error>) -> &core::error::Error {
    //     self.0.get(rep)
    // }

    #[inline]
    pub(super) fn insert_stream_error<T, E>(&mut self, error: E) -> Result<Result<T, StreamError>>
    where
        E: Into<core::error::Error>,
    {
        Ok(Err(StreamError::LastOperationFailed(
            self.0.insert(error.into()),
        )))
    }
}
