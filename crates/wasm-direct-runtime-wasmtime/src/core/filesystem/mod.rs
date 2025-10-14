mod file;
mod filter;
mod fs;

use std::sync::Arc;

use wasm_direct_async_runtime::fd::{self, IntoAnyFd};
use wasm_direct_bindgen_abi_wasmtime::bindings::core::{
    error::{ErrorKind, IoErrorKind},
    filesystem::{Filesystem as WasmFilesystem, *},
};
use wasmtime::{
    Result,
    component::{HasData, Resource},
};

use crate::{core::filesystem::filter::http::TransferEncodingFilter, types::Map};

pub(crate) use self::file::{FileLike, dma_len};
use self::fs::DynFilesystem;
pub use self::{
    file::{DynFile, FileIO, FileMode, PersistentFd, SocketFd},
    fs::{Filesystem, LocalFilesystem},
};

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub(super) struct StoreBuilder {
    #[cfg_attr(feature = "clap", command(flatten))]
    local_filesystem: self::fs::LocalFilesystemBuilder,
}

impl StoreBuilder {
    pub(super) fn build(self) -> Store {
        let Self { local_filesystem } = self;

        let mut filesystems = Map::default();
        let default_filesystem = {
            let filesystem: DynFilesystem = Arc::new(local_filesystem.build());
            filesystems.insert_raw(filesystem)
        };

        Store {
            default_filesystem,
            files: Default::default(),
            filesystems,
        }
    }
}

#[derive(Debug)]
pub struct Store {
    default_filesystem: u32,
    files: Map<File, DynFile>,
    filesystems: Map<WasmFilesystem, DynFilesystem>,
}

impl HasData for Store {
    type Data<'a> = &'a mut Self;
}

impl Host for Store {}

impl HostFile for Store {
    async fn chunked(&mut self, self_: Resource<File>, mode: ChunkMode) {
        let file = self.get_mut(&self_);
        let filter = match mode {
            ChunkMode::TransferEncoding => Box::new(TransferEncodingFilter::default()),
        };
        file.set_filter(filter)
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
        let bytes = ::bytes::BytesMut::from(::bytes::Bytes::from(bytes));
        let mode = FileMode::bidirect();
        let file = DynFile::from_bytes(bytes, mode);
        self.files.insert(file)
    }

    async fn flush(&mut self, self_: Resource<File>) -> Result<(), Error> {
        let file = self.get_mut(&self_);
        file.flush().await?;
        Ok(())
    }

    async fn metadata(&mut self, self_: Resource<File>) -> Result<Metadata, Error> {
        let file = self.get_mut(&self_);
        file.metadata().ok_or_else(|| {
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

impl HostFilesystem for Store {
    // async fn connect(&mut self, name: String) -> Result<Resource<WasmFilesystem>, Error> {
    //     todo!()
    // }

    async fn current(&mut self) -> Result<Resource<WasmFilesystem>, Error> {
        Ok(Resource::new_own(self.default_filesystem))
    }

    async fn create(
        &mut self,
        self_: Resource<WasmFilesystem>,
        key: String,
        mkdir: bool,
    ) -> Result<Resource<File>, Error> {
        let fs = self.filesystems.get(&self_);
        let file = fs.create(key, mkdir).await?;
        Ok(self.files.insert(file))
    }

    async fn entry(
        &mut self,
        self_: Resource<WasmFilesystem>,
        key: String,
        options: EntryOptions,
    ) -> Result<FileEntry, Error> {
        let fs = self.filesystems.get(&self_);
        fs.entry(key, options).await
    }

    async fn exists(&mut self, self_: Resource<WasmFilesystem>, key: String) -> Result<(), Error> {
        let fs = self.filesystems.get(&self_);
        fs.exists(key).await
    }

    async fn get(
        &mut self,
        self_: Resource<WasmFilesystem>,
        key: String,
    ) -> Result<Resource<File>, Error> {
        let fs = self.filesystems.get(&self_);
        let file = fs.get(key).await?;
        Ok(self.files.insert(file))
    }

    async fn metadata(
        &mut self,
        self_: Resource<WasmFilesystem>,
        key: String,
    ) -> Result<Metadata, Error> {
        let fs = self.filesystems.get(&self_);
        fs.metadata(key).await
    }

    async fn mkdir(
        &mut self,
        self_: Resource<WasmFilesystem>,
        key: String,
        recursive: bool,
    ) -> Result<(), Error> {
        let fs = self.filesystems.get(&self_);
        fs.mkdir(key, recursive).await
    }

    async fn remove(
        &mut self,
        self_: Resource<WasmFilesystem>,
        key: String,
        options: RemoveOptions,
    ) -> Result<(), Error> {
        let fs = self.filesystems.get(&self_);
        fs.remove(key, options).await
    }

    async fn rename(
        &mut self,
        self_: Resource<WasmFilesystem>,
        src: String,
        dst: String,
    ) -> Result<(), Error> {
        let fs = self.filesystems.get(&self_);
        fs.rename(src, dst).await
    }

    async fn drop(&mut self, rep: Resource<WasmFilesystem>) -> Result<()> {
        if rep.rep() != self.default_filesystem {
            self.filesystems.remove_drop(rep)?;
        }
        Ok(())
    }
}

impl Store {
    pub(super) fn clear(&mut self) {
        // TODO: To be implemented!
        self.files.clear();
        // self.filesystems.clear();
    }

    pub(crate) fn current(&mut self) -> &DynFilesystem {
        let rep = self.default_filesystem;
        self.filesystems.get_raw(rep)
    }

    #[inline]
    pub(crate) fn get_mut<T>(&mut self, rep: &Resource<T>) -> &mut DynFile
    where
        T: FileLike,
    {
        let rep = rep.rep();
        self.files.get_mut_raw(rep)
    }

    #[inline]
    pub(crate) fn get_disjoint_mut<const N: usize>(
        &mut self,
        reps: [&u32; N],
    ) -> [&mut DynFile; N] {
        self.files.get_disjoint_mut(reps)
    }

    #[inline]
    pub(crate) fn insert(&mut self, value: DynFile) -> Resource<File> {
        self.files.insert(value)
    }

    // #[inline]
    // pub(crate) async fn insert_owned<T>(&mut self, file: T) -> Resource<File>
    // where
    //     T: FileIO,
    // {
    //     let value = file.into_dyn().await;
    //     self.files.insert_dyn(value)
    // }

    pub(crate) fn insert_pipe_persistent<T>(&mut self, fd: fd::RawFd, mode: FileMode) -> Resource<T>
    where
        T: FileLike,
    {
        let value = DynFile::from_pipe_persistent(fd.into_any_fd(), mode);
        self.files.insert_dyn(value)
    }

    // #[inline]
    // pub(crate) async fn remove<T, O>(&mut self, rep: Resource<T>) -> O
    // where
    //     T: FileLike,
    //     O: FileIO,
    // {
    //     let file = self.remove_raw(rep);
    //     O::downcast(file).await
    // }

    #[inline]
    pub(crate) fn remove_raw<T>(&mut self, rep: Resource<T>) -> DynFile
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
