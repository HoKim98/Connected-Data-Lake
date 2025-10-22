use std::{
    collections::VecDeque,
    io,
    path::{Path, PathBuf},
};

use wasm_direct_async_runtime::{fs, ops};
use wasm_direct_fs_sdk::{
    EntryOptions, Error, FileEntry, Metadata, RemoveOptions, convert_metadata,
    file::{BuiltinFileMode, DynFile},
    utils::file::is_dir,
};

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct Builder {
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "fs-local-root",
            env = "FS_LOCAL_ROOT",
            value_name = "PATH",
            default_value = "./root",
        )
    )]
    fs_local_root: PathBuf, // TODO: Migrate into `wasm-direct-broker-fs`
}

impl ::wasm_direct_fs_sdk::FilesystemBuilder for Builder {
    type Target = Filesystem;

    async fn build(self) -> io::Result<Self::Target> {
        let Self {
            fs_local_root: root,
        } = self;
        Ok(Filesystem {
            prefix: root.to_string_lossy().len(),
            root,
        })
    }
}

#[derive(Debug)]
pub struct Filesystem {
    prefix: usize,
    root: PathBuf,
}

impl Filesystem {
    fn parse_path(&self, s: &str) -> PathBuf {
        let path = self.root.join(s.trim_start_matches('/'));

        #[cfg(debug_assertions)]
        if !path.starts_with(&self.root) {
            panic!("Cannot take absolute path");
        }
        path
    }
}

impl ::wasm_direct_fs_sdk::Filesystem for Filesystem {
    async fn create(&self, key: String, mkdir: bool) -> Result<DynFile, Error> {
        let path = self.parse_path(&key);
        let options = fs::FileOptions::default().create().write_only();
        if mkdir && let Some(path) = path.parent() {
            let recursive = true;
            ops::mkdir(path, recursive).await?;
        }
        let file = ops::open_file_with_statx(&path, options).await?;
        let direct = false;
        let mode = BuiltinFileMode::write_only();
        Ok(DynFile::from_file(file, key, direct, mode))
    }

    async fn entry(&self, key: String, options: EntryOptions) -> Result<FileEntry, Error> {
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
    }

    async fn exists(&self, key: String) -> Result<(), Error> {
        let path = self.parse_path(&key);
        ops::statx(&path).await?;
        Ok(())
    }

    async fn get(&self, key: String) -> Result<DynFile, Error> {
        let path = self.parse_path(&key);
        let options = fs::FileOptions::default().read_only();
        let file = ops::open_file_with_statx(&path, options).await?;
        let direct = false;
        let mode = BuiltinFileMode::read_only();
        Ok(DynFile::from_file(file, key, direct, mode))
    }

    async fn metadata(&self, key: String) -> Result<Metadata, Error> {
        let path = self.parse_path(&key);
        let metadata = ops::statx(&path).await?;
        Ok(convert_metadata(key, &metadata))
    }

    async fn mkdir(&self, key: String, recursive: bool) -> Result<(), Error> {
        let path = self.parse_path(&key);
        ops::mkdir(&path, recursive).await?;
        Ok(())
    }

    async fn remove(&self, key: String, options: RemoveOptions) -> Result<(), Error> {
        let path = self.parse_path(&key);
        let options = match options {
            RemoveOptions::All => fs::UnlinkOptions::All,
            RemoveOptions::Directory => fs::UnlinkOptions::Directory,
            RemoveOptions::File => fs::UnlinkOptions::File,
        };
        ops::unlink(&path, options).await?;
        Ok(())
    }

    async fn rename(&self, src: String, dst: String) -> Result<(), Error> {
        let src = self.parse_path(&src);
        let dst = self.parse_path(&dst);
        ops::rename(&src, &dst).await?;
        Ok(())
    }
}
