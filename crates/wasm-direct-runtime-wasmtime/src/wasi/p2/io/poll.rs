use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::io::poll::*;
use wasmtime::{
    Result,
    component::{HasData, Resource},
};

#[derive(Debug, Default)]
pub(crate) struct Store {}

impl HasData for Store {
    type Data<'a> = &'a mut Self;
}

impl Host for Store {
    async fn poll(&mut self, _: Vec<Resource<Pollable>>) -> Vec<u32> {
        todo!()
    }
}

impl HostPollable for Store {
    async fn ready(&mut self, _: Resource<Pollable>) -> bool {
        todo!()
    }

    async fn block(&mut self, _: Resource<Pollable>) {
        todo!()
    }

    async fn drop(&mut self, _: Resource<Pollable>) -> Result<()> {
        todo!()
    }
}

impl Store {
    #[inline]
    pub(super) fn clear(&mut self) {}
}
