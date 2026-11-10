//! Attribute files of sysfs, procfs and cgroupfs through the core `fs`
//! operations.
//!
//! A read takes `pread` from offset zero until a zero-length answer, which
//! serves procfs files that report size zero and sysfs files that report a
//! page. A write hands the whole value to one `pwrite` at offset zero, the
//! single call a sysfs store method receives.

use alloc::{string::String, vec::Vec};
use core::{ffi::c_char, pin::pin};

use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, IntoRawFd},
    fs::{FileMetadata, FileOptions},
    futures::StreamExt,
    path::PathBuf,
};

use crate::{
    consts::attr::{CHUNK, LINK_ROOM},
    fault::{Fault, Result, bail},
};

/// A byte count as the core operations spell it.
pub(crate) fn count(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Reads a whole attribute.
pub async fn read(path: &str) -> Result<Vec<u8>> {
    let path = PathBuf::try_new(path)?;
    let options = FileOptions::default().read_only();
    let fd = builtins::fs::open_file(&path, options).await?;
    let mut bytes = Vec::new();
    let result = loop {
        let Ok(offset) = i64::try_from(bytes.len()) else {
            break Ok(());
        };
        match builtins::pipe::pread(
            fd.as_raw_fd(),
            offset,
            &mut bytes,
            CHUNK,
            false,
        )
        .await
        {
            Ok(0) => break Ok(()),
            Ok(_) => {}
            Err(error) => break Err(error),
        }
    };
    let closed = builtins::pipe::close(fd.into_raw_fd()).await;
    result.and(closed)?;
    Ok(bytes)
}

/// Reads `len` bytes of an attribute from `offset`.
pub async fn read_at(path: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
    let path = PathBuf::try_new(path)?;
    let options = FileOptions::default().read_only();
    let fd = builtins::fs::open_file(&path, options).await?;
    let mut bytes = Vec::with_capacity(len);
    let result = match i64::try_from(offset) {
        Ok(offset) => builtins::pipe::pread(
            fd.as_raw_fd(),
            offset,
            &mut bytes,
            count(len),
            false,
        )
        .await
        .map(drop),
        Err(_) => Err(ErrorKind::InvalidInput.into()),
    };
    let closed = builtins::pipe::close(fd.into_raw_fd()).await;
    result.and(closed)?;
    Ok(bytes)
}

/// Reads an attribute as text with the surrounding white space trimmed.
pub async fn text(path: &str) -> Result<String> {
    let bytes = read(path).await?;
    let text = String::from_utf8(bytes)?;
    Ok(String::from(text.trim()))
}

/// Reads a flag attribute: `0` reads false, every other text true.
pub async fn flag(path: &str) -> Result<bool> {
    Ok(text(path).await? != "0")
}

/// Reads an attribute as text, or `None` when the file is absent.
pub async fn text_opt(path: &str) -> Result<Option<String>> {
    match text(path).await {
        Ok(text) => Ok(Some(text)),
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Writes a whole value from offset zero in one call.
pub async fn write(path: &str, value: &[u8]) -> Result<()> {
    write_at(path, 0, value).await
}

/// Writes a value at `offset` in one call.
pub async fn write_at(path: &str, offset: u64, value: &[u8]) -> Result<()> {
    let file = PathBuf::try_new(path)?;
    let options = FileOptions::default().write_only();
    let fd = builtins::fs::open_file(&file, options).await?;
    let written = match i64::try_from(offset) {
        Ok(offset) => {
            builtins::pipe::pwrite(
                value,
                fd.as_raw_fd(),
                offset,
                count(value.len()),
                false,
            )
            .await
        }
        Err(_) => Err(ErrorKind::InvalidInput.into()),
    };
    let closed = builtins::pipe::close(fd.into_raw_fd()).await;
    let written = match written {
        Ok(written) => written,
        Err(error) => {
            let words = alloc::format!(
                "{path} stops {:?} at {offset}: {error}",
                String::from_utf8_lossy(value)
            );
            return Err(Fault::new(*error.kind(), words));
        }
    };
    closed?;
    if written != count(value.len()) {
        bail!(
            WriteZero,
            "{path} takes {written} of {} bytes at {offset}",
            value.len()
        );
    }
    Ok(())
}

/// Replaces a regular file through a sibling temporary file and a rename.
pub async fn replace(path: &str, value: &[u8]) -> Result<()> {
    let staged = alloc::format!("{path}.new");
    let staged_path = PathBuf::try_new(staged.as_str())?;
    let options = FileOptions::default().create().write_only().append();
    let fd = builtins::fs::open_file(&staged_path, options).await?;
    let written = builtins::pipe::pwrite(
        value,
        fd.as_raw_fd(),
        0,
        count(value.len()),
        false,
    )
    .await;
    let synced = builtins::fs::fsync(fd.as_raw_fd()).await;
    let closed = builtins::pipe::close(fd.into_raw_fd()).await;
    written?;
    synced?;
    closed?;
    let target = PathBuf::try_new(path)?;
    Ok(builtins::fs::rename(&staged_path, &target).await?)
}

/// The metadata of a path.
pub async fn metadata(path: &str) -> Result<FileMetadata> {
    let path = PathBuf::try_new(path)?;
    Ok(builtins::fs::statx(&path).await?)
}

/// Answers whether a path exists.
pub async fn exists(path: &str) -> bool {
    metadata(path).await.is_ok()
}

/// Creates a directory and its parents.
pub async fn mkdir(path: &str) -> Result<()> {
    let path = PathBuf::try_new(path)?;
    match builtins::fs::mkdir(&path, 0o755, true).await {
        Err(error) if *error.kind() == ErrorKind::AlreadyExists => Ok(()),
        other => Ok(other?),
    }
}

/// Removes an empty directory.
pub async fn rmdir(path: &str) -> Result<()> {
    let path = PathBuf::try_new(path)?;
    Ok(builtins::fs::rmdir(&path).await?)
}

/// Removes a file.
pub async fn unlink(path: &str) -> Result<()> {
    let path = PathBuf::try_new(path)?;
    Ok(builtins::fs::unlink(&path).await?)
}

/// The entry names of a directory in sorted order, dot entries left out.
pub async fn names(path: &str) -> Result<Vec<String>> {
    let path = PathBuf::try_new(path)?;
    let stream = builtins::fs_stream::listdir(&path).await?;
    let mut stream = pin!(stream);
    let mut names = Vec::new();
    while let Some(entry) = stream.next().await {
        let entry = entry?;
        let Ok(name) = entry.name() else { continue };
        let Ok(name) = name.to_str() else { continue };
        if name != "." && name != ".." {
            names.push(String::from(name));
        }
    }
    names.sort();
    Ok(names)
}

/// The target of a symbolic link.
pub async fn link(path: &str) -> Result<String> {
    let path = PathBuf::try_new(path)?;
    let mut room = LINK_ROOM;
    loop {
        let mut target = Vec::<u8>::with_capacity(room);
        // SAFETY: the path is NUL-terminated and alive, and the buffer holds
        // `room` writable bytes for the whole call.
        let read = unsafe {
            builtins::fs::read_link_raw(
                path.as_ptr(),
                count(path.len_with_nul()),
                target.as_mut_ptr().cast::<c_char>(),
                count(room),
            )
            .await?
        };
        let Ok(read) = usize::try_from(read) else {
            bail!(InvalidData, "link {path:?} answers {read} bytes");
        };
        if read < room {
            // SAFETY: the host filled `read` bytes, fewer than the room.
            unsafe { target.set_len(read) };
            return Ok(String::from_utf8(target)?);
        }
        room = room.saturating_mul(2);
    }
}

/// The last path segment of a symbolic link target.
pub async fn link_name(path: &str) -> Result<Option<String>> {
    match link(path).await {
        Ok(target) => Ok(target.rsplit('/').next().map(String::from)),
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Parses `0x`-prefixed or bare hexadecimal text.
pub fn hex(text: &str) -> Option<u32> {
    let digits = text.trim().trim_start_matches("0x");
    u32::from_str_radix(digits, 16).ok()
}
