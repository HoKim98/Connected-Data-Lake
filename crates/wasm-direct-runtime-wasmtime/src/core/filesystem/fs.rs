use std::{
    collections::VecDeque,
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
};

use wasm_direct_async_runtime::{fs, future::DynSendFuture, ops};
use wasm_direct_bindgen_abi_wasmtime::bindings::core::{
    error::Error,
    filesystem::{EntryOptions, FileEntry, Metadata, RemoveOptions},
};
use wasm_direct_utils::file::is_dir;

use crate::core::filesystem::FileMode;

use super::file::DynFile;

pub(crate) type DynFilesystem = Arc<dyn Filesystem>;

pub(super) fn convert_metadata(key: String, metadata: &fs::FileMetadata) -> Metadata {
    Metadata {
        etag: None,
        key,
        last_modified: metadata.mtime.timestamp_nanos_opt(),
        mode: metadata.mode,
        size: metadata.size,
    }
}

pub trait Filesystem
where
    Self: fmt::Debug + Send + Sync,
{
    fn create(&self, key: String, mkdir: bool) -> DynSendFuture<'_, Result<DynFile, Error>>;

    fn entry(
        &self,
        key: String,
        options: EntryOptions,
    ) -> DynSendFuture<'_, Result<FileEntry, Error>>;

    fn exists(&self, key: String) -> DynSendFuture<'_, Result<(), Error>>;

    fn get(&self, key: String) -> DynSendFuture<'_, Result<DynFile, Error>>;

    fn metadata(&self, key: String) -> DynSendFuture<'_, Result<Metadata, Error>>;

    fn mkdir(&self, key: String, recursive: bool) -> DynSendFuture<'_, Result<(), Error>>;

    fn remove(&self, key: String, options: RemoveOptions) -> DynSendFuture<'_, Result<(), Error>>;

    fn rename(&self, src: String, dst: String) -> DynSendFuture<'_, Result<(), Error>>;
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub(super) struct LocalFilesystemBuilder {
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "fs-local-root",
            env = "FS_LOCAL_ROOT",
            value_name = "PATH",
            default_value = Self::default_root(),
        )
    )]
    root: PathBuf, // TODO: Migrate into `wasm-direct-broker-fs`
}

impl Default for LocalFilesystemBuilder {
    fn default() -> Self {
        Self {
            root: Self::default_root().into(),
        }
    }
}

impl LocalFilesystemBuilder {
    const fn default_root() -> &'static str {
        "./data"
    }

    pub(super) fn build(self) -> LocalFilesystem {
        let Self { root } = self;
        LocalFilesystem {
            prefix: root.to_string_lossy().len(),
            root,
        }
    }
}

#[derive(Debug)]
pub struct LocalFilesystem {
    prefix: usize,
    root: PathBuf,
}

impl LocalFilesystem {
    fn parse_path(&self, s: &str) -> PathBuf {
        let path = self.root.join(s.trim_start_matches('/'));

        #[cfg(debug_assertions)]
        if !path.starts_with(&self.root) {
            panic!("Cannot take absolute path");
        }
        path
    }
}

impl Filesystem for LocalFilesystem {
    fn create(&self, key: String, mkdir: bool) -> DynSendFuture<'_, Result<DynFile, Error>> {
        Box::pin(async move {
            let path = self.parse_path(&key);
            let options = fs::FileOptions::default().create().write_only();
            if mkdir && let Some(path) = path.parent() {
                let recursive = true;
                ops::mkdir(path, recursive).await?;
            }
            let file = ops::open_file_with_statx(&path, options).await?;
            let direct = false;
            let mode = FileMode::write_only();
            Ok(DynFile::from_file(file, key, direct, mode))
        })
    }

    fn entry(
        &self,
        key: String,
        options: EntryOptions,
    ) -> DynSendFuture<'_, Result<FileEntry, Error>> {
        Box::pin(async move {
            let EntryOptions {
                max_entries,
                prefix,
                recursive,
                sorted,
            } = options;

            let max_entries = max_entries as usize;

            // Get a file metadata
            let mut path = self.parse_path(&key);
            if let Some(prefix) = prefix {
                path = path.join(prefix);
            }
            let fs::FileMetadata { mode, mtime, size } = ops::statx(&path).await?;

            // Hide the base path
            let path_to_key = |path: &Path| -> String {
                #[cfg(debug_assertions)]
                if !path.starts_with(&self.root) {
                    panic!("Cannot take absolute path");
                }

                path.to_string_lossy()[self.prefix..].into()
            };

            // Is it a directory?
            if is_dir(mode) {
                // Prepare buffers
                let mut entries = Vec::with_capacity(max_entries);
                let mut next = VecDeque::with_capacity(max_entries);
                let mut outputs = Vec::with_capacity(max_entries);

                // Fill buffers
                next.push_back(path);
                while let Some(path) = next.pop_front() {
                    if entries.len() >= max_entries {
                        entries.truncate(max_entries);
                        break;
                    }

                    ops::read_dir(&path, &mut entries).await?;
                    if sorted {
                        // TODO: Sort recursively (=> convert the alg to DFS)
                        entries.sort_by(|a, b| a.path.cmp(&b.path));
                    }
                    for entry in entries.drain(..) {
                        let fs::DirEntry {
                            metadata: fs::FileMetadata { mode, mtime, size },
                            path,
                        } = entry;

                        let key = path_to_key(&path);

                        if recursive && is_dir(mode) {
                            next.push_back(path);
                        }

                        outputs.push(Metadata {
                            etag: None,
                            key,
                            last_modified: mtime.timestamp_nanos_opt(),
                            mode,
                            size,
                        });
                    }
                }
                Ok(FileEntry::Dir(outputs))
            } else {
                let key = path_to_key(&path);

                Ok(FileEntry::File(Metadata {
                    etag: None,
                    key,
                    last_modified: mtime.timestamp_nanos_opt(),
                    mode,
                    size,
                }))
            }
        })
    }

    fn exists(&self, key: String) -> DynSendFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            let path = self.parse_path(&key);
            ops::statx(&path).await?;
            Ok(())
        })
    }

    fn get(&self, key: String) -> DynSendFuture<'_, Result<DynFile, Error>> {
        Box::pin(async move {
            let path = self.parse_path(&key);
            let options = fs::FileOptions::default().read_only();
            let file = ops::open_file_with_statx(&path, options).await?;
            let direct = false;
            let mode = FileMode::read_only();
            Ok(DynFile::from_file(file, key, direct, mode))
        })
    }

    fn metadata(&self, key: String) -> DynSendFuture<'_, Result<Metadata, Error>> {
        Box::pin(async move {
            let path = self.parse_path(&key);
            let metadata = ops::statx(&path).await?;
            Ok(convert_metadata(key, &metadata))
        })
    }

    fn mkdir(&self, key: String, recursive: bool) -> DynSendFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            let path = self.parse_path(&key);
            ops::mkdir(&path, recursive).await?;
            Ok(())
        })
    }

    fn remove(&self, key: String, options: RemoveOptions) -> DynSendFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            let path = self.parse_path(&key);
            let options = match options {
                RemoveOptions::All => fs::UnlinkOptions::All,
                RemoveOptions::Directory => fs::UnlinkOptions::Directory,
                RemoveOptions::File => fs::UnlinkOptions::File,
            };
            ops::unlink(&path, options).await?;
            Ok(())
        })
    }

    fn rename(&self, src: String, dst: String) -> DynSendFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            let src = self.parse_path(&src);
            let dst = self.parse_path(&dst);
            ops::rename(&src, &dst).await?;
            Ok(())
        })
    }
}
