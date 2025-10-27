use std::{borrow::Cow, sync::Arc};

use wasm_direct_async_runtime::{
    buf::BufDyn,
    fd::{self, IntoAnyFd},
};
use wasm_direct_bindgen_abi_wasmtime::bindings::core::{
    error::{ErrorKind, IoErrorKind},
    filesystem::{Filesystem as WasmFilesystem, *},
};
use wasm_direct_plugin_http::transfer_encoding;
use wasm_direct_plugin_sdk::{
    Plugin,
    fs::{BoxedFile, DynFile, FileMode, Filesystem},
};
use wasmtime::{
    Result,
    component::{HasData, Resource},
};

use crate::types::Map;

pub(crate) trait FileLike
where
    Self: 'static,
{
}

impl FileLike for File {}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub(super) struct StoreBuilder {}

impl StoreBuilder {
    pub(super) fn build<P>(self, plugin: &Arc<P>) -> Store<P>
    where
        P: Plugin,
    {
        let Self {} = self;
        Store {
            files: Default::default(),
            fs: Default::default(),
            plugin: plugin.clone(),
        }
    }
}

#[derive(Debug)]
pub struct Store<P>
where
    P: Plugin,
{
    files: Map<File, DynFile<P::BytesMut>>,
    fs: Map<WasmFilesystem, ()>,
    plugin: Arc<P>,
}

impl<P> HasData for Store<P>
where
    P: Plugin,
{
    type Data<'a> = &'a mut Self;
}

impl<P> Host for Store<P> where P: Plugin {}

impl<P> HostFile for Store<P>
where
    P: Plugin,
{
    async fn chunked(&mut self, self_: Resource<File>, mode: ChunkMode) {
        let file = self.get_mut(&self_);
        let filter = match mode {
            ChunkMode::TransferEncoding => {
                Box::new(transfer_encoding::TransferEncodingFilter::default())
            }
        };
        file.add_filter_dyn(filter)
    }

    async fn copy(&mut self, self_: Resource<File>, to: Resource<File>) -> Result<u64, Error> {
        let [src, dst] = {
            let src = self_.rep();
            let dst = to.rep();
            self.get_disjoint_mut([&src, &dst])
        };
        let filled = {
            let len = u64::MAX;
            src.splice(dst, len).await?
        };
        Ok(filled)
    }

    async fn from_bytes(&mut self, bytes: Vec<u8>) -> Resource<File> {
        type File<B> = ::wasm_direct_plugin_fs::File<B>;

        let bytes = P::BytesMut::from_vec(bytes);
        let mode = FileMode::bidirect();
        let file = DynFile::<_, File<_>>::from_bytes(bytes, mode);
        self.files.insert(file.boxed())
    }

    async fn flush(&mut self, self_: Resource<File>) -> Result<(), Error> {
        let file = self.get_mut(&self_);
        file.flush().await?;
        Ok(())
    }

    async fn metadata(&mut self, self_: Resource<File>) -> Result<Metadata, Error> {
        let file = self.get_mut(&self_);
        file.metadata().map(Cow::into_owned).ok_or_else(|| {
            let kind = ErrorKind::Io(IoErrorKind::NotFound);
            let message = "Not a file";
            Error {
                kind,
                message: Some(message.into()),
            }
        })
    }

    async fn read(&mut self, self_: Resource<File>, len: u64) -> Result<Vec<u8>, Error> {
        let file = self.get_mut(&self_);
        let buf = file.peek(len).await?;
        Ok(buf.to_vec())
    }

    async fn read_to_end(&mut self, self_: Resource<File>) -> Result<Vec<u8>, Error> {
        let file = self.get_mut(&self_);
        let buf = file.peek_to_end().await?;
        Ok(buf.to_vec())
    }

    async fn reserve(&mut self, self_: Resource<File>, additional: u64) -> Result<u64, Error> {
        let file = self.get_mut(&self_);
        let allocated = file.reserve(additional).await?;
        Ok(allocated)
    }

    async fn sync(&mut self, self_: Resource<File>) -> Result<(), Error> {
        let file = self.get_mut(&self_);
        let () = file.sync().await?;
        Ok(())
    }

    async fn write(
        &mut self,
        self_: Resource<File>,
        bytes: Vec<u8>,
        flush: bool,
    ) -> Result<u64, Error> {
        let file = self.get_mut(&self_);
        if flush {
            let filled = file.write(&bytes).await?;
            file.flush().await?;
            Ok(filled)
        } else {
            let filled = file.write_buffer(&bytes);
            Ok(filled)
        }
    }

    #[inline]
    async fn drop(&mut self, rep: Resource<File>) -> Result<()> {
        let mut file = self.remove_raw(rep);
        if let Err(error) = file.flush().await {
            #[cfg(feature = "tracing")]
            ::tracing::error!("Failed to flush the file: {error}");
            let _ = error;
        }
        Ok(())
    }
}

impl<P> HostFilesystem for Store<P>
where
    P: Plugin,
{
    // async fn connect(&mut self, name: String) -> Result<Resource<WasmFilesystem>, Error> {
    //     todo!()
    // }

    async fn current(&mut self) -> Result<Resource<WasmFilesystem>, Error> {
        Ok(self.fs.insert(()))
    }

    async fn create(
        &mut self,
        self_: Resource<WasmFilesystem>,
        key: String,
        mkdir: bool,
    ) -> Result<Resource<File>, Error> {
        let &() = self.fs.get(&self_);
        let fs = &self.plugin;
        let file = fs.create(key, mkdir).await?;
        Ok(self.files.insert(file))
    }

    async fn entry(
        &mut self,
        self_: Resource<WasmFilesystem>,
        key: String,
        options: EntryOptions,
    ) -> Result<FileEntry, Error> {
        let &() = self.fs.get(&self_);
        let fs = &self.plugin;
        fs.entry(key, options).await.map_err(Into::into)
    }

    async fn exists(&mut self, self_: Resource<WasmFilesystem>, key: String) -> Result<(), Error> {
        let &() = self.fs.get(&self_);
        let fs = &self.plugin;
        fs.exists(key).await.map_err(Into::into)
    }

    async fn get(
        &mut self,
        self_: Resource<WasmFilesystem>,
        key: String,
    ) -> Result<Resource<File>, Error> {
        let &() = self.fs.get(&self_);
        let fs = &self.plugin;
        let file = fs.get(key).await?;
        Ok(self.files.insert(file))
    }

    async fn metadata(
        &mut self,
        self_: Resource<WasmFilesystem>,
        key: String,
    ) -> Result<Metadata, Error> {
        let &() = self.fs.get(&self_);
        let fs = &self.plugin;
        fs.metadata(key).await.map_err(Into::into)
    }

    async fn mkdir(
        &mut self,
        self_: Resource<WasmFilesystem>,
        key: String,
        recursive: bool,
    ) -> Result<(), Error> {
        let &() = self.fs.get(&self_);
        let fs = &self.plugin;
        fs.mkdir(key, recursive).await.map_err(Into::into)
    }

    async fn remove(
        &mut self,
        self_: Resource<WasmFilesystem>,
        key: String,
        options: RemoveOptions,
    ) -> Result<(), Error> {
        let &() = self.fs.get(&self_);
        let fs = &self.plugin;
        fs.remove(key, options).await.map_err(Into::into)
    }

    async fn rename(
        &mut self,
        self_: Resource<WasmFilesystem>,
        src: String,
        dst: String,
    ) -> Result<(), Error> {
        let &() = self.fs.get(&self_);
        let fs = &self.plugin;
        fs.rename(src, dst).await.map_err(Into::into)
    }

    async fn drop(&mut self, rep: Resource<WasmFilesystem>) -> Result<()> {
        self.fs.remove_drop(rep)
    }
}

impl<P> Store<P>
where
    P: Plugin,
{
    pub(super) fn clear(&mut self) {
        // TODO: To be implemented!
        self.files.clear();
        self.fs.clear();
    }

    #[inline]
    pub(crate) fn current(
        &self,
    ) -> &Arc<impl Filesystem<P::BytesMut, File = BoxedFile<P::BytesMut>>> {
        &self.plugin
    }

    #[inline]
    pub(crate) fn get_mut<F>(&mut self, rep: &Resource<F>) -> &mut DynFile<P::BytesMut>
    where
        F: FileLike,
    {
        let rep = rep.rep();
        self.files.get_mut_raw(rep)
    }

    #[inline]
    pub(crate) fn get_disjoint_mut<const N: usize>(
        &mut self,
        reps: [&u32; N],
    ) -> [&mut DynFile<P::BytesMut>; N] {
        self.files.get_disjoint_mut(reps)
    }

    #[inline]
    pub(crate) fn insert(&mut self, value: DynFile<P::BytesMut>) -> Resource<File> {
        self.files.insert(value)
    }

    // #[inline]
    // pub(crate) async fn insert_owned<T>(&mut self, file: T) -> Resource<File>
    // where
    //     T: FileIO<P::BytesMut>,
    // {
    //     let value = file.into_dyn().await;
    //     self.files.insert_dyn(value)
    // }

    pub(crate) fn insert_pipe_persistent<T>(&mut self, fd: fd::RawFd, mode: FileMode) -> Resource<T>
    where
        T: FileLike,
    {
        type File<B> = ::wasm_direct_plugin_fs::File<B>;

        let value = DynFile::<_, File<_>>::from_pipe_persistent(fd.into_any_fd(), mode);
        self.files.insert_dyn(value.boxed())
    }

    // #[inline]
    // pub(crate) async fn remove<T, O>(&mut self, rep: Resource<T>) -> O
    // where
    //     T: FileLike,
    //     O: FileIO<P::BytesMut>,
    // {
    //     let file = self.remove_raw(rep);
    //     O::downcast(file).await
    // }

    #[inline]
    pub(crate) fn remove_raw<T>(&mut self, rep: Resource<T>) -> DynFile<P::BytesMut>
    where
        T: FileLike,
    {
        let rep = rep.rep();
        self.files.remove_raw(rep)
    }

    #[inline]
    pub(crate) fn remove_drop<T>(&mut self, rep: Resource<T>) -> Result<()>
    where
        T: FileLike,
    {
        let _ = self.files.remove_raw(rep.rep());
        Ok(())
    }
}
