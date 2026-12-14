//! Whole-file reads, appends and atomic replacement through the
//! wasm-direct-core `fs` and `pipe` operations.

use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::AsRawFd,
    fs::{File, FileOptions},
    path::PathBuf,
    result::Result,
};

use crate::consts::io::CHUNK;
pub use crate::consts::io::{LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN};

fn path(text: &str) -> Result<PathBuf> {
    PathBuf::try_from(text)
}

/// Opens a file, answering `None` when it is absent.
pub async fn open(text: &str, options: FileOptions) -> Result<Option<File>> {
    match File::open(&path(text)?, options).await {
        Ok(file) => Ok(Some(file)),
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Reads an open file from `offset` until a read answers zero bytes.
pub async fn read_from(file: &File, offset: u64) -> Result<Vec<u8>> {
    let size = file.metadata.size.saturating_sub(offset);
    let mut buf = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    let mut at = offset;
    // the size the open reported first, then small reads until one answers
    // zero bytes (a file that grew, or one whose size reads as zero)
    let mut want = size.max(1);
    loop {
        let start = i64::try_from(at).unwrap_or(i64::MAX);
        let read = builtins::pipe::pread(
            file.as_raw_fd(),
            start,
            &mut buf,
            want,
            false,
        )
        .await?;
        if read == 0 {
            break;
        }
        at = at.saturating_add(read);
        want = CHUNK;
    }
    Ok(buf)
}

/// Reads a whole file, answering `None` when it is absent.
pub async fn read(text: &str) -> Result<Option<Vec<u8>>> {
    let Some(file) = open(text, FileOptions::default().read_only()).await?
    else {
        return Ok(None);
    };
    let result = read_from(&file, 0).await;
    file.close().await?;
    result.map(Some)
}

/// Reads the calling process's mount table through Linux's procfs entry.
pub(crate) async fn mount_table() -> Option<Vec<u8>> {
    const BOOTSTRAP: &str = "/proc";
    read(&format!("{BOOTSTRAP}/self/mountinfo")).await.ok()?
}

/// Resolves the visible procfs mount from the calling process's mount table.
pub(crate) async fn procfs() -> Option<String> {
    procfs_in(&mount_table().await?)
}

pub(crate) fn procfs_in(table: &[u8]) -> Option<String> {
    const BOOTSTRAP: &str = "/proc";
    let mut directories =
        table.split(|byte| *byte == b'\n').filter_map(|line| {
            let line = core::str::from_utf8(line).ok()?;
            let (mount, filesystem) = line.split_once(" - ")?;
            if filesystem.split_ascii_whitespace().next()? != "proc" {
                return None;
            }
            let mut fields = mount.split_ascii_whitespace().skip(3);
            if fields.next()? != "/" {
                return None;
            }
            fields.next().filter(|directory| directory.starts_with('/'))
        });
    // The bootstrap mount exposes the same PID namespace as the table.
    let first = directories.next()?;
    let directory = if first == BOOTSTRAP {
        first
    } else {
        directories
            .find(|directory| *directory == BOOTSTRAP)
            .unwrap_or(first)
    };
    Some(mount_path(directory))
}

pub(crate) fn mount_path(directory: &str) -> String {
    // Decode the backslash last so a literal escape stays literal.
    directory
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Reads at most `len` bytes from the start of a file.
pub async fn read_head(text: &str, len: u64) -> Result<Option<Vec<u8>>> {
    let Some(file) = open(text, FileOptions::default().read_only()).await?
    else {
        return Ok(None);
    };
    let mut buf = Vec::new();
    let result =
        builtins::pipe::pread(file.as_raw_fd(), 0, &mut buf, len, false).await;
    file.close().await?;
    result?;
    Ok(Some(buf))
}

/// Writes every byte at `offset`.
async fn write_at(file: &File, mut offset: u64, bytes: &[u8]) -> Result<u64> {
    let mut done = 0usize;
    while done < bytes.len() {
        let rest = &bytes[done..];
        let count = u64::try_from(rest.len()).unwrap_or(u64::MAX);
        let start = i64::try_from(offset).unwrap_or(i64::MAX);
        let wrote =
            builtins::pipe::pwrite(rest, file.as_raw_fd(), start, count, false)
                .await?;
        if wrote == 0 {
            bail!(WriteZero, "the file takes zero bytes");
        }
        done =
            done.saturating_add(usize::try_from(wrote).unwrap_or(usize::MAX));
        offset = offset.saturating_add(wrote);
    }
    Ok(offset)
}

/// Reads standard input to its end.
pub async fn read_stdin() -> Result<Vec<u8>> {
    let mut input = Vec::new();
    while builtins::pipe::read(0, &mut input, CHUNK, false).await? > 0 {}
    Ok(input)
}

/// Writes every byte to standard output.
pub async fn write_stdout(bytes: &[u8]) -> Result<()> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let count = u64::try_from(rest.len()).unwrap_or(u64::MAX);
        let wrote = builtins::pipe::write(rest, 1, count, false).await?;
        let Some(next) = usize::try_from(wrote)
            .ok()
            .filter(|wrote| *wrote > 0)
            .and_then(|wrote| rest.get(wrote..))
        else {
            bail!(WriteZero, "standard output takes zero bytes");
        };
        rest = next;
    }
    Ok(())
}

/// Appends bytes at the end of a file, creating it when absent; answers the
/// new size.
pub async fn append(text: &str, bytes: &[u8]) -> Result<u64> {
    let file =
        File::open(&path(text)?, FileOptions::default().create().write_only())
            .await?;
    let result = write_at(&file, file.metadata.size, bytes).await;
    let flushed = file.flush().await;
    file.close().await?;
    let size = result?;
    flushed?;
    Ok(size)
}

/// Replaces a file atomically: a temporary sibling takes the bytes and a
/// rename puts it in place.
pub async fn replace(text: &str, bytes: &[u8]) -> Result<()> {
    let temporary = format!("{text}.next");
    let temporary_path = path(&temporary)?;
    match builtins::fs::unlink(&temporary_path).await {
        Ok(()) => {}
        Err(error) if *error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let file = File::open(
        &temporary_path,
        FileOptions::default().create().write_only(),
    )
    .await?;
    let result = write_at(&file, 0, bytes).await;
    let flushed = file.flush().await;
    file.close().await?;
    result?;
    flushed?;
    builtins::fs::rename(&temporary_path, &path(text)?).await
}

/// Creates a directory and its parents.
pub async fn mkdir(text: &str) -> Result<()> {
    match builtins::fs::mkdir(&path(text)?, 0o755, true).await {
        Ok(()) => Ok(()),
        Err(error) if *error.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

/// An exclusive or read `flock` held until [`Lock::release`].
pub struct Lock {
    file: File,
}

impl Lock {
    /// Takes the lock on `text`, creating the file when absent. The
    /// non-blocking form lets the runtime run other works while it waits.
    pub async fn take(text: &str, exclusive: bool) -> Result<Self> {
        let file = File::open(
            &path(text)?,
            FileOptions::default().create().read_write(),
        )
        .await?;
        let mode = if exclusive { LOCK_EX } else { LOCK_SH };
        if let Err(error) =
            builtins::fs::flock(file.as_raw_fd(), mode | LOCK_NB).await
        {
            if let Err(error) = file.close().await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to close a file: {error}"
                );
            }
            return Err(error);
        }
        Ok(Self { file })
    }

    /// Gives the lock back.
    pub async fn release(self) -> Result<()> {
        let unlocked =
            builtins::fs::flock(self.file.as_raw_fd(), LOCK_UN).await;
        self.file.close().await?;
        unlocked
    }
}
