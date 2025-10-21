pub extern crate wasm_direct_utils as utils;

pub mod file;
pub mod filter;

use std::{fmt, io};

use utils::clap::{Args, FromArgMatches};
use wasm_direct_async_runtime::{dma::DMAKind, fs};
pub use wasm_direct_bindgen_abi_wasmtime::bindings::core::filesystem::{
    EntryOptions, Error, FileEntry, Metadata, RemoveOptions,
};

use self::file::DynFile;

pub fn convert_metadata(key: String, metadata: &fs::FileMetadata) -> Metadata {
    Metadata {
        etag: None,
        key,
        last_modified: metadata.mtime.timestamp_nanos_opt(),
        mode: metadata.mode,
        size: metadata.size,
    }
}

pub trait FilesystemBuilder
where
    Self: Clone + fmt::Debug + Args + FromArgMatches,
{
    type Target: Filesystem;

    fn build(self) -> impl Future<Output = io::Result<Self::Target>> + Send;

    #[inline]
    fn dma(&self) -> DMAKind {
        Default::default()
    }
}

pub trait Filesystem
where
    Self: fmt::Debug + Send + Sync,
{
    fn create(
        &self,
        key: String,
        mkdir: bool,
    ) -> impl Future<Output = Result<DynFile, Error>> + Send;

    fn entry(
        &self,
        key: String,
        options: EntryOptions,
    ) -> impl Future<Output = Result<FileEntry, Error>> + Send;

    fn exists(&self, key: String) -> impl Future<Output = Result<(), Error>> + Send;

    fn get(&self, key: String) -> impl Future<Output = Result<DynFile, Error>> + Send;

    fn metadata(&self, key: String) -> impl Future<Output = Result<Metadata, Error>> + Send;

    fn mkdir(&self, key: String, recursive: bool)
    -> impl Future<Output = Result<(), Error>> + Send;

    fn remove(
        &self,
        key: String,
        options: RemoveOptions,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    fn rename(&self, src: String, dst: String) -> impl Future<Output = Result<(), Error>> + Send;
}
