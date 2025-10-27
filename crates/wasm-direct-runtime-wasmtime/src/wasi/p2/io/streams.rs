use std::io;

use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::io::streams::*;
use wasm_direct_plugin_sdk::Plugin;
use wasmtime::{Result, component::Resource};

use crate::{core::filesystem::FileLike, state::State};

impl FileLike for InputStream {}
impl FileLike for OutputStream {}

impl<P> Host for State<P> where P: Plugin {}

impl<P> HostInputStream for State<P>
where
    P: Plugin,
{
    async fn read(
        &mut self,
        self_: Resource<InputStream>,
        len: u64,
    ) -> Result<Result<Vec<u8>, StreamError>> {
        let file = self.core.filesystem.get_mut(&self_);
        match file.peek(len).await {
            Ok(contents) => Ok(Ok(contents.to_vec())),
            Err(error) => self.wasi.p2.io.stream_error(error),
        }
    }

    #[inline]
    async fn blocking_read(
        &mut self,
        self_: Resource<InputStream>,
        len: u64,
    ) -> Result<Result<Vec<u8>, StreamError>> {
        self.read(self_, len).await
    }

    async fn skip(
        &mut self,
        self_: Resource<InputStream>,
        len: u64,
    ) -> Result<Result<u64, StreamError>> {
        let file = self.core.filesystem.get_mut(&self_);
        let pos = io::SeekFrom::Current(len.try_into().ok().unwrap_or(i64::MAX));
        let result = file.seek_head(pos).await;
        self.wasi.p2.io.stream_try(result)
    }

    #[inline]
    async fn blocking_skip(
        &mut self,
        self_: Resource<InputStream>,
        len: u64,
    ) -> Result<Result<u64, StreamError>> {
        self.skip(self_, len).await
    }

    async fn subscribe(&mut self, _: Resource<InputStream>) -> Result<Resource<Pollable>> {
        todo!()
    }

    #[inline]
    async fn drop(&mut self, rep: Resource<InputStream>) -> Result<()> {
        self.core.filesystem.remove_drop(rep)
    }
}

impl<P> HostOutputStream for State<P>
where
    P: Plugin,
{
    async fn check_write(&mut self, _: Resource<OutputStream>) -> Result<Result<u64, StreamError>> {
        todo!()
    }

    async fn write(
        &mut self,
        self_: Resource<OutputStream>,
        contents: Vec<u8>,
    ) -> Result<Result<(), StreamError>> {
        let file = self.core.filesystem.get_mut(&self_);
        file.write_buffer(&contents);
        Ok(Ok(()))
    }

    async fn blocking_write_and_flush(
        &mut self,
        self_: Resource<OutputStream>,
        contents: Vec<u8>,
    ) -> Result<Result<(), StreamError>> {
        match {
            let self_ = Resource::new_borrow(self_.rep());
            self.write(self_, contents).await?
        } {
            Ok(_) => self.flush(self_).await,
            Err(error) => Ok(Err(error)),
        }
    }

    async fn flush(&mut self, self_: Resource<OutputStream>) -> Result<Result<(), StreamError>> {
        let file = self.core.filesystem.get_mut(&self_);
        let result = file.flush().await;
        self.wasi.p2.io.stream_try(result)
    }

    #[inline]
    async fn blocking_flush(
        &mut self,
        self_: Resource<OutputStream>,
    ) -> Result<Result<(), StreamError>> {
        self.flush(self_).await
    }

    async fn subscribe(&mut self, _: Resource<OutputStream>) -> Result<Resource<Pollable>> {
        todo!()
    }

    async fn write_zeroes(
        &mut self,
        _: Resource<OutputStream>,
        _: u64,
    ) -> Result<Result<(), StreamError>> {
        todo!()
    }

    #[inline]
    async fn blocking_write_zeroes_and_flush(
        &mut self,
        self_: Resource<OutputStream>,
        len: u64,
    ) -> Result<Result<(), StreamError>> {
        match {
            let self_ = Resource::new_borrow(self_.rep());
            self.write_zeroes(self_, len).await?
        } {
            Ok(_) => self.flush(self_).await,
            Err(error) => Ok(Err(error)),
        }
    }

    async fn splice(
        &mut self,
        dst: Resource<OutputStream>,
        src: Resource<InputStream>,
        len: u64,
    ) -> Result<Result<u64, StreamError>> {
        let [src, dst] = {
            let src = src.rep();
            let dst = dst.rep();
            self.core.filesystem.get_disjoint_mut([&src, &dst])
        };
        let result = src.splice(dst, len).await;
        self.wasi.p2.io.stream_try(result)
    }

    #[inline]
    async fn blocking_splice(
        &mut self,
        self_: Resource<OutputStream>,
        src: Resource<InputStream>,
        len: u64,
    ) -> Result<Result<u64, StreamError>> {
        self.splice(self_, src, len).await
    }

    #[inline]
    async fn drop(&mut self, rep: Resource<OutputStream>) -> Result<()> {
        self.core.filesystem.remove_drop(rep)
    }
}
