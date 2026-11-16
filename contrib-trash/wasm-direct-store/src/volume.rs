//! Maps data and host paths onto Filesystem names, with whole-file helpers
//! over them.

use alloc::{format, string::String, vec::Vec};

use serde_json::Value;
use wasm_direct_core::result::Result;
use wasm_direct_fs::Filesystem;

/// Where one path lives.
pub(crate) enum Place {
    /// A file that lives only in the Filesystem.
    Data(String),
    /// A host file mirrored under `host/` (absolute paths) or `repository/`
    /// (relative paths).
    Mirror(String),
}

fn trim(path: &str) -> &str {
    let mut path = path.trim_end_matches('/');
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    path
}

/// One Filesystem with the host data path its root stands for.
#[derive(Copy, Clone, Debug)]
pub struct Volume {
    fs: Filesystem,
    data: &'static str,
}

impl Volume {
    /// The Filesystem rooted at `root`; paths under `data` name its files.
    pub const fn new(root: &'static str, data: &'static str) -> Self {
        Self {
            fs: Filesystem::new(root),
            data,
        }
    }

    /// The Filesystem every path of this volume lands in.
    pub const fn filesystem(&self) -> Filesystem {
        self.fs
    }

    pub(crate) fn place(&self, path: &str) -> Place {
        let path = trim(path);
        let data = trim(self.data);
        if path == data {
            return Place::Data(String::new());
        }
        if let Some(rest) = path
            .strip_prefix(data)
            .and_then(|rest| rest.strip_prefix('/'))
        {
            return Place::Data(rest.into());
        }
        match path.strip_prefix('/') {
            Some(rest) => Place::Mirror(format!("host/{rest}")),
            None => Place::Mirror(format!("repository/{path}")),
        }
    }

    /// Returns the Filesystem name that stores `path`.
    pub fn name(&self, path: &str) -> String {
        match self.place(path) {
            Place::Data(name) | Place::Mirror(name) => name,
        }
    }

    /// The Filesystem name of `path`, importing a mirrored host file first.
    async fn current(&self, path: &str) -> Result<String> {
        match self.place(path) {
            Place::Data(name) => Ok(name),
            Place::Mirror(name) => {
                self.fs.import(path, &name, &[], false).await?;
                Ok(name)
            }
        }
    }

    /// Reads a whole file.
    pub async fn read(&self, path: &str) -> Result<Vec<u8>> {
        self.fs.read(&self.current(path).await?).await
    }

    /// Reads up to `length` bytes from `offset`.
    pub async fn read_range(
        &self,
        path: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>> {
        self.fs
            .read_range(&self.current(path).await?, offset, length)
            .await
    }

    /// Reads a whole file as JSON.
    pub async fn read_json(&self, path: &str) -> Result<Value> {
        Ok(::serde_json::from_slice(&self.read(path).await?)?)
    }

    /// Returns `{name, algorithm, object, size, created, modified}`.
    pub async fn metadata(&self, path: &str) -> Result<Value> {
        self.fs.metadata(&self.current(path).await?).await
    }

    /// Replaces a file in one atomic step; mirrored files reach the host too.
    pub async fn write_atomic(&self, path: &str, bytes: &[u8]) -> Result<()> {
        match self.place(path) {
            Place::Data(name) => self.fs.write(&name, bytes).await.map(|_| ()),
            Place::Mirror(name) => {
                self.fs.write(&name, bytes).await?;
                self.fs.export(&name, path).await.map(|_| ())
            }
        }
    }

    /// Lists one directory: `[{name, directory, file, symlink}]`.
    pub async fn list(&self, path: &str) -> Result<Vec<Value>> {
        self.fs.list(&self.current(path).await?).await
    }

    /// Removes a file or directory from the Filesystem.
    pub async fn remove(&self, path: &str) -> Result<()> {
        self.fs.delete(&self.name(path)).await
    }

    /// Moves a file or directory inside the Filesystem.
    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.fs.rename(&self.name(from), &self.name(to)).await
    }
}
