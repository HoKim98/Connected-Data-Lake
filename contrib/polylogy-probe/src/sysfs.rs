//! Reading the kernel's attribute trees through the core file operations.
//!
//! A sysfs attribute reports a size of 4096 and a procfs file a size of
//! zero, so every read here is a `pread` loop from offset zero. The kernel
//! answers a sysfs attribute whole in its first read (a text attribute up to
//! its page, a binary one up to its size), as a regular file answers up to
//! its end, so an attribute read ends on the first read shorter than the
//! bytes asked: one open, one `pread` and one close. A procfs sequence file
//! answers in pieces, so its reads ([`read_bytes`], [`proc_text`]) end on
//! the first read answering zero bytes. Every `pread` returns after its
//! first transfer. Directories come from `listdir`; the walk names every
//! entry by the directory it sits in and reads links only through the files
//! behind them.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};

use wasm_direct_core::{
    builtins,
    fd::{IntoRawFd, RawFd},
    fs::FileOptions,
    futures::StreamExt,
    path::PathBuf,
    primitive::{Primitive, U64Primitive},
    result::Result,
};

use crate::consts::sysfs::CHUNK;

/// The kind of one directory entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Directory,
    File,
    Link,
    Other,
}

/// One directory entry, `.` and `..` left out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub kind: EntryKind,
}

/// Reads one descriptor from `offset` zero: each `pread` starts where the
/// bytes read so far end and returns after its first transfer; the read ends
/// on a zero-byte answer, and with `short` on an answer below [`CHUNK`].
async fn read_until(fd: RawFd, short: bool) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    loop {
        let offset = buf.len().to_u64().to_i64();
        let read =
            builtins::pipe::pread(fd, offset, &mut buf, CHUNK, true).await?;
        if read == 0 || (short && read < CHUNK) {
            return Ok(buf);
        }
    }
}

async fn read_path(path: &str, short: bool) -> Result<Vec<u8>> {
    let path = PathBuf::try_from(path)?;
    let options = FileOptions::default().read_only();
    let fd = builtins::fs::open_file(&path, options).await?.into_raw_fd();
    let read = read_until(fd, short).await;
    let closed = builtins::pipe::close(fd).await;
    let buf = read?;
    closed?;
    Ok(buf)
}

/// Reads a whole file to its first zero-byte read, whatever size its
/// metadata reports: procfs sequence files and pipes.
pub async fn read_bytes(path: &str) -> Result<Vec<u8>> {
    read_path(path, false).await
}

/// Reads a sysfs attribute or a regular file: the read ends on the first
/// answer shorter than the bytes asked.
pub async fn read_attr(path: &str) -> Result<Vec<u8>> {
    read_path(path, true).await
}

fn trimmed(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.trim_end_matches(['\n', '\0']).to_string()
}

/// Reads a whole procfs file with its trailing newline removed.
pub async fn read_text(path: &str) -> Result<String> {
    Ok(trimmed(&read_bytes(path).await?))
}

/// Reads a whole procfs file, answering `None` when the kernel holds it back.
pub async fn proc_text(path: &str) -> Option<String> {
    read_text(path).await.ok()
}

/// Reads a text attribute with its trailing newline removed, answering
/// `None` when the kernel holds it back.
pub async fn text(path: &str) -> Option<String> {
    read_attr(path).await.ok().map(|bytes| trimmed(&bytes))
}

/// Parses a decimal attribute text.
pub fn parse<T: core::str::FromStr>(text: Option<String>) -> Option<T> {
    text.and_then(|text| text.trim().parse().ok())
}

/// Reads a hexadecimal attribute such as `0x1ed2`.
pub async fn hex(path: &str) -> Option<u32> {
    let text = text(path).await?;
    let digits = text.trim().trim_start_matches("0x");
    u32::from_str_radix(digits, 16).ok()
}

/// Reads a decimal attribute.
pub async fn number<T: core::str::FromStr>(path: &str) -> Option<T> {
    text(path).await?.trim().parse().ok()
}

/// Lists one directory.
pub async fn list(path: &str) -> Result<Vec<Entry>> {
    let path = PathBuf::try_from(path)?;
    let mut stream = builtins::fs_stream::listdir(&path).await?;
    let mut entries = Vec::new();
    while let Some(entry) = stream.next().await {
        let entry = entry?;
        let Ok(name) = entry.name() else { continue };
        let Ok(name) = name.to_str() else { continue };
        if name == "." || name == ".." {
            continue;
        }
        let kind = if entry.is_dir() {
            EntryKind::Directory
        } else if entry.is_symlink() {
            EntryKind::Link
        } else if entry.is_file() {
            EntryKind::File
        } else {
            EntryKind::Other
        };
        entries.push(Entry {
            name: name.to_string(),
            kind,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// Lists one directory, answering an empty list when it is absent.
pub async fn names(path: &str) -> Vec<String> {
    list(path)
        .await
        .map(|entries| entries.into_iter().map(|entry| entry.name).collect())
        .unwrap_or_default()
}

/// Answers whether a path exists.
pub async fn exists(path: &str) -> bool {
    match PathBuf::try_from(path) {
        Ok(path) => builtins::fs::statx(&path).await.is_ok(),
        Err(_) => false,
    }
}

/// Splits `KEY=VALUE` lines, as `uevent` files carry them.
pub fn pairs(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect()
}

/// Expands a CPU or node list such as `0-3,8,10-11`.
pub fn ranges(text: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in text.trim().split(',').filter(|part| !part.is_empty()) {
        match part.split_once('-') {
            Some((low, high)) => {
                if let (Ok(low), Ok(high)) =
                    (low.parse::<u32>(), high.parse::<u32>())
                {
                    out.extend(low..=high);
                }
            }
            None => {
                if let Ok(value) = part.parse() {
                    out.push(value);
                }
            }
        }
    }
    out
}

/// Joins a directory and an entry name.
pub fn join(dir: &str, name: &str) -> String {
    let mut path = String::with_capacity(dir.len() + name.len() + 1);
    path.push_str(dir.trim_end_matches('/'));
    path.push('/');
    path.push_str(name);
    path
}

/// Returns the size of a buffer as the `u64` the core operations take.
pub fn len_u64(len: usize) -> u64 {
    len.to_u64()
}

/// Returns a `u64` count as a `usize`, saturating.
pub fn to_usize(value: u64) -> usize {
    value.to_usize_or_max()
}
