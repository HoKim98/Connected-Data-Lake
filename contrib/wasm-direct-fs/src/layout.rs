//! Maps user-defined file names onto the `table`, `objects` and `stats`
//! directories under one root.

use alloc::{format, string::String};

use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    futures::TryStreamExt,
    path::PathBuf,
    result::Result,
};

pub(crate) use crate::consts::layout::{BUCKETS, SUFFIX};

/// Accepts a relative `a/b/c` name whose segments are plain file names.
pub(crate) fn file(name: &str) -> Result<&str> {
    if name.is_empty() {
        bail!(InvalidInput, "empty file name");
    }
    directory(name)
}

/// Accepts a relative directory name; the empty name is the root.
pub(crate) fn directory(name: &str) -> Result<&str> {
    if name.is_empty() {
        return Ok(name);
    }
    if name.len() > 4096
        || name.split('/').any(|segment| {
            segment.is_empty()
                || segment == "."
                || segment == ".."
                || segment.len() > 240
                || segment.bytes().any(|byte| byte == 0)
        })
    {
        bail!(
            InvalidInput,
            "a directory name requires NUL-free segments of 1 to 240 bytes other than `.` and `..`"
        );
    }
    Ok(name)
}

pub(crate) fn parent(name: &str) -> &str {
    name.rsplit_once('/').map_or("", |(parent, _)| parent)
}

pub(crate) fn join(root: &str, area: &str, name: &str) -> String {
    if name.is_empty() {
        format!("{root}/{area}")
    } else {
        format!("{root}/{area}/{name}")
    }
}

/// The bucket of one name segment: the low five bits of its FNV-1a value as
/// one character of `0-9a-v`. Each table directory holds only these 32
/// buckets, so every directory listing stays inside one `readdir` buffer.
pub(crate) fn bucket(segment: &str) -> char {
    let mut value: u32 = 0x811c_9dc5;
    for byte in segment.bytes() {
        value ^= u32::from(byte);
        value = value.wrapping_mul(0x0100_0193);
    }
    char::from(BUCKETS[usize::from(value.to_le_bytes()[0] & 31)])
}

/// The table directory of `name`: `a/c` maps to `table/<b(a)>/a/<b(c)>/c`,
/// every segment inside its bucket; the empty name is `table` itself.
pub(crate) fn table(root: &str, name: &str) -> String {
    let mut path = format!("{root}/table");
    if !name.is_empty() {
        for segment in name.split('/') {
            path.push('/');
            path.push(bucket(segment));
            path.push('/');
            path.push_str(segment);
        }
    }
    path
}

/// The bucket directory that holds the row or the subdirectory `name`.
pub(crate) fn holder(root: &str, name: &str) -> String {
    let (parent, leaf) = name.rsplit_once('/').unwrap_or(("", name));
    format!("{}/{}", table(root, parent), bucket(leaf))
}

pub(crate) fn row(root: &str, name: &str) -> String {
    let mut path = table(root, name);
    path.push_str(SUFFIX);
    path
}

pub(crate) fn shard(root: &str, key: &str) -> String {
    format!("{root}/objects/{}", &key[..2])
}

pub(crate) fn object(root: &str, key: &str) -> String {
    format!("{root}/objects/{}/{key}", &key[..2])
}

pub(crate) fn path(value: &str) -> Result<PathBuf> {
    PathBuf::try_from(value)
}

/// Moves a file or a directory tree to `destination` with one atomic rename.
pub(crate) async fn relocate(source: &str, destination: &str) -> Result<()> {
    builtins::fs::rename(&path(source)?, &path(destination)?).await
}

pub(crate) async fn mkdir(value: &str) -> Result<()> {
    builtins::fs::mkdir(&path(value)?, 0o700, true).await
}

/// Hands every entry of `directory`, `.` and `..` included, to `visit` in
/// listing order as its name, whether it is a directory and whether it is a
/// regular file; answers `false` for an absent directory.
pub(crate) async fn list(
    directory: &str,
    mut visit: impl FnMut(&str, bool, bool),
) -> Result<bool> {
    let mut listing =
        match builtins::fs_stream::listdir(&path(directory)?).await {
            Ok(listing) => listing,
            Err(error) if missing(&error) => return Ok(false),
            Err(error) => return Err(error),
        };
    while let Some(entry) = listing.try_next().await? {
        let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
        let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
        visit(name, entry.is_dir(), entry.is_file());
    }
    Ok(true)
}

/// Whether `error` answers a missing file or directory.
pub fn missing(error: &wasm_direct_core::error::Error) -> bool {
    *error.kind() == ErrorKind::NotFound
}
