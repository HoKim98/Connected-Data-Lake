//! The root of a host process, for host code that calls the filesystem
//! from plain functions: a compiler, a cache, a runtime's telemetry.
//!
//! [`attach`] names the root once per process (the gateway attaches its
//! `--fs-root`), and [`attached`] answers it everywhere else;
//! [`attached_or_default`] answers it or attaches the default root a
//! [`StoreBuilder`] names, the root of the user's cache directory, first. A
//! [`Store`] runs each command on a thread of its own, which drives the
//! command on a wasm-direct runtime of its own, so a caller on any thread
//! (inside a runtime or outside one) waits for the answer the same way, and
//! callers on several threads run side by side.

extern crate std;

use alloc::{string::String, vec::Vec};
use core::future::Future;
use std::{
    path::PathBuf,
    sync::{OnceLock, mpsc},
    thread,
};

use wasm_direct_core::{
    error::{Error, ErrorKind},
    result::Result,
};

use crate::consts::store::{CACHE, ROOT, WRITER_PART};
use crate::{Filesystem, Stat, rows::Values};

/// A blocking handle on one root.
pub struct Store {
    fs: Filesystem,
}

static ATTACHED: OnceLock<Store> = OnceLock::new();

/// The default root [`StoreBuilder::build`] names.
static DEFAULT: OnceLock<PathBuf> = OnceLock::new();

/// The cache directories of the user a host process names, out of which
/// [`StoreBuilder::build`] makes the default root of [`attached_or_default`].
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
#[derive(Clone, Debug, Default)]
pub struct StoreBuilder {
    /// The cache directory the default root lives in
    #[cfg_attr(
        feature = "clap",
        arg(env = "XDG_CACHE_HOME", long = "fs-cache-home", global = true)
    )]
    pub cache_home: Option<PathBuf>,

    /// The home directory whose `.cache` holds the default root otherwise
    #[cfg_attr(
        feature = "clap",
        arg(env = "HOME", long = "fs-home", global = true)
    )]
    pub home: Option<PathBuf>,
}

impl StoreBuilder {
    /// Names the default root of this process: `<cache_home>/wasm-direct-fs`,
    /// else `<home>/.cache/wasm-direct-fs`; the first default a process names
    /// stays.
    pub fn build(self) {
        let Self { cache_home, home } = self;
        if let Some(cache) =
            cache_home.or_else(|| home.map(|home| home.join(CACHE)))
        {
            DEFAULT.get_or_init(|| cache.join(ROOT));
        }
    }
}

/// Names the root of this process and answers its store; the first root a
/// process attaches stays.
pub fn attach(root: &str) -> &'static Store {
    ATTACHED.get_or_init(|| Store::open(root))
}

/// The store of the root this process attached.
pub fn attached() -> Option<&'static Store> {
    ATTACHED.get()
}

/// The store of the root this process attached, or of the default root a
/// [`StoreBuilder`] named, attached first.
pub fn attached_or_default() -> Option<&'static Store> {
    if let Some(store) = attached() {
        return Some(store);
    }
    let root = DEFAULT.get()?;
    std::fs::create_dir_all(root).ok()?;
    Some(attach(root.to_str()?))
}

/// A file a [`Store`] writes part by part: every byte written goes to the
/// store thread of the write, which stages the object as it arrives, and
/// [`Writer::finish`] publishes the file.
pub struct Writer {
    parts: Option<mpsc::SyncSender<Vec<u8>>>,
    held: Vec<u8>,
    answer: Option<thread::JoinHandle<Result<String>>>,
}

impl Writer {
    fn hand_over(&mut self) -> std::io::Result<()> {
        if self.held.is_empty() {
            return Ok(());
        }
        let part =
            core::mem::replace(&mut self.held, Vec::with_capacity(WRITER_PART));
        self.parts
            .as_ref()
            .ok_or(std::io::ErrorKind::BrokenPipe)?
            .send(part)
            .map_err(|_| std::io::ErrorKind::BrokenPipe.into())
    }

    /// Publishes the file and answers the object key of its contents.
    pub fn finish(mut self) -> Result<String> {
        self.hand_over()
            .map_err(|_| Error::from(ErrorKind::BrokenPipe))?;
        self.parts = None;
        let answer = self.answer.take().ok_or(ErrorKind::BrokenPipe)?;
        answer
            .join()
            .map_err(|_| Error::from(ErrorKind::BrokenPipe))?
    }
}

impl std::io::Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.held.extend_from_slice(bytes);
        if self.held.len() >= WRITER_PART {
            self.hand_over()?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The object key a write answered in its row, or the standing row's.
async fn written(
    fs: Filesystem,
    name: &str,
    row: serde_json::Value,
) -> Result<String> {
    match row.get("object").and_then(serde_json::Value::as_str) {
        Some(key) => Ok(String::from(key)),
        None => Ok(fs.stat(name).await?.object),
    }
}

impl Store {
    /// Opens a store on `root`.
    pub fn open(root: &str) -> Self {
        Self {
            fs: Filesystem::new(String::from(root).leak()),
        }
    }

    /// The filesystem this store commands.
    pub const fn filesystem(&self) -> Filesystem {
        self.fs
    }

    /// Runs one command on a thread of its own and answers its result.
    pub fn run<R, F, C>(&self, command: C) -> Result<R>
    where
        R: Send + 'static,
        F: Future<Output = Result<R>>,
        C: FnOnce(Filesystem) -> F + Send + 'static,
    {
        let fs = self.fs;
        thread::Builder::new()
            .name(String::from("wasm-direct-fs-store"))
            .spawn(move || wasm_direct_core::try_block_on(command(fs)))
            .map_err(|_| Error::from(ErrorKind::OutOfMemory))?
            .join()
            .map_err(|_| Error::from(ErrorKind::BrokenPipe))?
    }

    /// Opens a file to write part by part; [`Writer::finish`] replaces the
    /// file with what was written.
    pub fn writer(&self, name: &str) -> Result<Writer> {
        let fs = self.fs;
        let name = String::from(name);
        let (parts, arrive) = mpsc::sync_channel::<Vec<u8>>(4);
        let answer = thread::Builder::new()
            .name(String::from("wasm-direct-fs-writer"))
            .spawn(move || {
                wasm_direct_core::try_block_on(async move {
                    let expected =
                        fs.stat(&name).await.ok().map(|stat| stat.object);
                    let mut fill = |buffer: &mut Vec<u8>| match arrive.recv() {
                        Ok(part) => {
                            buffer.extend_from_slice(&part);
                            false
                        }
                        Err(_) => true,
                    };
                    let row = fs
                        .write_parts_if(&name, expected.as_deref(), &mut fill)
                        .await?;
                    written(fs, &name, row).await
                })
            })
            .map_err(|_| Error::from(ErrorKind::OutOfMemory))?;
        Ok(Writer {
            parts: Some(parts),
            held: Vec::with_capacity(WRITER_PART),
            answer: Some(answer),
        })
    }

    /// The entries of a directory: each name, and whether it is a directory.
    pub fn entries(&self, directory: &str) -> Result<Vec<(String, bool)>> {
        let directory = String::from(directory);
        self.run(move |fs| async move {
            Ok(fs
                .list(&directory)
                .await?
                .into_iter()
                .filter_map(|entry| {
                    let name = entry.get("name")?.as_str()?;
                    let leaf = name.rsplit('/').next().unwrap_or(name);
                    Some((
                        String::from(leaf),
                        entry
                            .get("directory")
                            .and_then(serde_json::Value::as_bool)
                            == Some(true),
                    ))
                })
                .collect())
        })
    }

    /// Reads a whole file.
    pub fn read(&self, name: &str) -> Result<Vec<u8>> {
        let name = String::from(name);
        self.run(move |fs| async move { fs.read(&name).await })
    }

    /// Reads up to `length` bytes of a file from `offset`.
    pub fn read_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>> {
        let name = String::from(name);
        self.run(
            move |fs| async move { fs.read_range(&name, offset, length).await },
        )
    }

    /// Reads up to `length` bytes of the object `key` from `offset`.
    pub fn read_object(
        &self,
        key: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>> {
        let key = String::from(key);
        self.run(move |fs| async move {
            let mut buffer = Vec::new();
            fs.read_object_into(&key, offset, length, &mut buffer)
                .await?;
            Ok(buffer)
        })
    }

    /// The table row of a file.
    pub fn stat(&self, name: &str) -> Result<Stat> {
        let name = String::from(name);
        self.run(move |fs| async move { fs.stat(&name).await })
    }

    /// The names of the files and directories of `directory`.
    pub fn names(&self, directory: &str) -> Result<Vec<String>> {
        let directory = String::from(directory);
        self.run(move |fs| async move { fs.names(&directory).await })
    }

    /// Replaces a file and answers the object key of its contents.
    pub fn write(&self, name: &str, bytes: Vec<u8>) -> Result<String> {
        let name = String::from(name);
        self.run(move |fs| async move {
            written(fs, &name, fs.write(&name, &bytes).await?).await
        })
    }

    /// Replaces a file while its row names `expected` (`None`: an absent
    /// name) and answers the object key of its contents.
    pub fn write_if(
        &self,
        name: &str,
        bytes: Vec<u8>,
        expected: Option<&str>,
    ) -> Result<String> {
        let name = String::from(name);
        let expected = expected.map(String::from);
        self.run(move |fs| async move {
            written(
                fs,
                &name,
                fs.write_if(&name, &bytes, expected.as_deref()).await?,
            )
            .await
        })
    }

    /// Removes a file or a directory.
    pub fn delete(&self, name: &str) -> Result<()> {
        let name = String::from(name);
        self.run(move |fs| async move { fs.delete(&name).await })
    }

    /// Publishes one row file under `area` and answers its name.
    pub fn publish_rows(
        &self,
        area: &str,
        columns: Vec<(String, Values)>,
    ) -> Result<String> {
        let area = String::from(area);
        self.run(move |fs| async move {
            let named: Vec<(&str, Values)> = columns
                .iter()
                .map(|(name, values)| (name.as_str(), values.clone()))
                .collect();
            let published = fs.publish_rows(&area, &named).await;
            let _ = fs.flush().await;
            published
        })
    }

    /// The host path of the published object `key`.
    pub fn object_path(&self, key: &str) -> Option<String> {
        self.fs.object_path(key)
    }

    /// Publishes the captured file contents as an immutable object and
    /// answers its row and host loader path.
    pub fn materialize(&self, name: &str) -> Result<(Stat, String)> {
        let name = String::from(name);
        self.run(move |fs| async move { fs.materialize(&name).await })
    }

    /// The host path of the object behind the file `name`.
    pub fn file_path(&self, name: &str) -> Option<String> {
        self.object_path(&self.stat(name).ok()?.object)
    }
}
