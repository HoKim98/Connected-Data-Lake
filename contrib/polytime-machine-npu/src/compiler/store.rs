//! Where the compiler reads and writes.
//!
//! Every byte the compiler, the offload runtime and the AOT lane read or
//! write lives in one wasm-direct-fs root: [`Store`] names its files and
//! objects, [`FsStore`] runs it on a root, and [`Origin`] says where the
//! bytes of a constant come from. Host paths stand at the edges only: the
//! object path a loader maps or `dlopen`s, and the export a host tool reads.

use std::path::PathBuf;

/// Where bytes come from: an object of a wasm-direct-fs root by its key, or
/// any other host file by its path, each at a byte offset.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Origin {
    Object { key: String, offset: u64 },
    Host { path: PathBuf, offset: u64 },
}

impl Origin {
    /// The byte offset inside the object or file.
    pub fn offset(&self) -> u64 {
        match self {
            Self::Object { offset, .. } | Self::Host { offset, .. } => *offset,
        }
    }

    /// The same object or file at `offset`.
    pub fn at(&self, offset: u64) -> Self {
        match self {
            Self::Object { key, .. } => Self::Object {
                key: key.clone(),
                offset,
            },
            Self::Host { path, .. } => Self::Host {
                path: path.clone(),
                offset,
            },
        }
    }

    /// The object key, for an object.
    pub fn key(&self) -> Option<&str> {
        match self {
            Self::Object { key, .. } => Some(key),
            Self::Host { .. } => None,
        }
    }
}

/// Files and objects of one root.
pub trait Store: Sync + Send {
    /// A whole file.
    fn read(&self, name: &str) -> Result<Vec<u8>, String>;
    /// Up to `length` bytes of a file from `offset`.
    fn read_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, String>;
    /// Up to `length` bytes of the object `key` from `offset`.
    fn read_object(
        &self,
        key: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, String>;
    /// The object key and size of a file.
    fn stat(&self, name: &str) -> Result<(String, u64), String>;
    /// The entries of a directory: each name, and whether it is a directory.
    fn entries(&self, directory: &str) -> Result<Vec<(String, bool)>, String>;
    /// Replaces a file and answers the object key of its contents.
    fn write(&self, name: &str, bytes: Vec<u8>) -> Result<String, String>;
    /// Replaces a file with what `produce` writes part by part and answers
    /// the object key of its contents.
    fn write_stream(
        &self,
        name: &str,
        produce: &mut dyn FnMut(&mut dyn std::io::Write) -> Result<(), String>,
    ) -> Result<String, String>;
    /// Removes a file or a directory.
    fn delete(&self, name: &str) -> Result<(), String>;
    /// The host path of the published object `key`.
    fn object_path(&self, key: &str) -> Result<PathBuf, String>;

    /// `length` bytes at `origin`.
    fn read_origin(
        &self,
        origin: &Origin,
        length: u64,
    ) -> Result<Vec<u8>, String> {
        match origin {
            Origin::Object { key, offset } => {
                self.read_object(key, *offset, length)
            }
            Origin::Host { path, offset } => {
                use std::io::{Read, Seek, SeekFrom};
                let mut file = std::fs::File::open(path)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                file.seek(SeekFrom::Start(*offset))
                    .map_err(|error| error.to_string())?;
                let mut bytes = Vec::new();
                file.take(length)
                    .read_to_end(&mut bytes)
                    .map_err(|error| error.to_string())?;
                Ok(bytes)
            }
        }
    }

    /// The origin of the bytes of the file `name` from byte zero.
    fn origin(&self, name: &str) -> Result<Origin, String> {
        Ok(Origin::Object {
            key: self.stat(name)?.0,
            offset: 0,
        })
    }
}

/// [`Store`] on a wasm-direct-fs root.
#[derive(Copy, Clone)]
pub struct FsStore {
    store: &'static wasm_direct_fs::store::Store,
}

fn failed(error: wasm_direct_core::error::Error) -> String {
    error.to_string()
}

impl FsStore {
    /// The root this process attached.
    pub fn attached() -> Option<Self> {
        wasm_direct_fs::store::attached().map(|store| Self { store })
    }

    /// The root this process attached; `root` becomes it at the first attach.
    pub fn attach(root: &str) -> Self {
        Self {
            store: wasm_direct_fs::store::attach(root),
        }
    }

    /// The root this process attached, else the root of the user's cache
    /// directory.
    pub fn attached_or_default() -> Option<Self> {
        wasm_direct_fs::store::attached_or_default().map(|store| Self { store })
    }

    fn published(&self, name: &str, key: String) -> Result<String, String> {
        let (row, _) = self.store.materialize(name).map_err(failed)?;
        if row.object != key {
            return Err(format!(
                "{name}: contents changed during object publication"
            ));
        }
        Ok(key)
    }

    /// The wasm-direct-fs store behind this one.
    pub fn store(&self) -> &'static wasm_direct_fs::store::Store {
        self.store
    }
}

impl Store for FsStore {
    fn read(&self, name: &str) -> Result<Vec<u8>, String> {
        self.store
            .read(name)
            .map_err(failed)
            .map_err(|error| format!("{name}: {error}"))
    }

    fn read_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, String> {
        self.store
            .read_range(name, offset, length)
            .map_err(failed)
            .map_err(|error| format!("{name}: {error}"))
    }

    fn read_object(
        &self,
        key: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, String> {
        self.store
            .read_object(key, offset, length)
            .map_err(failed)
            .map_err(|error| format!("object {key}: {error}"))
    }

    fn stat(&self, name: &str) -> Result<(String, u64), String> {
        self.store
            .materialize(name)
            .map(|(stat, _)| (stat.object, stat.size))
            .map_err(failed)
            .map_err(|error| format!("{name}: {error}"))
    }

    fn entries(&self, directory: &str) -> Result<Vec<(String, bool)>, String> {
        self.store
            .entries(directory)
            .map_err(failed)
            .map_err(|error| format!("{directory}: {error}"))
    }

    fn write(&self, name: &str, bytes: Vec<u8>) -> Result<String, String> {
        let key = self
            .store
            .write(name, bytes)
            .map_err(failed)
            .map_err(|error| format!("{name}: {error}"))?;
        self.published(name, key)
    }

    fn write_stream(
        &self,
        name: &str,
        produce: &mut dyn FnMut(&mut dyn std::io::Write) -> Result<(), String>,
    ) -> Result<String, String> {
        let mut writer = self.store.writer(name).map_err(failed)?;
        produce(&mut writer)?;
        let key = writer
            .finish()
            .map_err(failed)
            .map_err(|error| format!("{name}: {error}"))?;
        self.published(name, key)
    }

    fn delete(&self, name: &str) -> Result<(), String> {
        self.store
            .delete(name)
            .map_err(failed)
            .map_err(|error| format!("{name}: {error}"))
    }

    fn object_path(&self, key: &str) -> Result<PathBuf, String> {
        self.store
            .object_path(key)
            .map(PathBuf::from)
            .ok_or_else(|| format!("object {key} lives in a table row"))
    }
}

/// [`Store`] of host files alone, by [`Origin::Host`]: what a process reads
/// before a root attaches.
#[derive(Copy, Clone)]
pub struct HostFiles;

impl Store for HostFiles {
    fn read(&self, name: &str) -> Result<Vec<u8>, String> {
        Err(format!("{name} needs an attached wasm-direct-fs root"))
    }

    fn read_range(
        &self,
        name: &str,
        _offset: u64,
        _length: u64,
    ) -> Result<Vec<u8>, String> {
        self.read(name)
    }

    fn read_object(
        &self,
        key: &str,
        _offset: u64,
        _length: u64,
    ) -> Result<Vec<u8>, String> {
        self.read(key)
    }

    fn stat(&self, name: &str) -> Result<(String, u64), String> {
        Err(format!("{name} needs an attached wasm-direct-fs root"))
    }

    fn entries(&self, directory: &str) -> Result<Vec<(String, bool)>, String> {
        Err(format!("{directory} needs an attached wasm-direct-fs root"))
    }

    fn write(&self, name: &str, _bytes: Vec<u8>) -> Result<String, String> {
        Err(format!("{name} needs an attached wasm-direct-fs root"))
    }

    fn write_stream(
        &self,
        name: &str,
        _produce: &mut dyn FnMut(&mut dyn std::io::Write) -> Result<(), String>,
    ) -> Result<String, String> {
        Err(format!("{name} needs an attached wasm-direct-fs root"))
    }

    fn delete(&self, name: &str) -> Result<(), String> {
        Err(format!("{name} needs an attached wasm-direct-fs root"))
    }

    fn object_path(&self, key: &str) -> Result<PathBuf, String> {
        Err(format!(
            "object {key} needs an attached wasm-direct-fs root"
        ))
    }
}
