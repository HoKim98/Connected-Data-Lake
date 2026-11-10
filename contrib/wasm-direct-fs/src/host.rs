//! Streams files between host paths and the table.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::AsRawFd,
    fs::{File, FileOptions},
    result::Result,
};

use crate::consts::host::{BATCH, DRAIN, PARALLEL};
use crate::{
    clock, group, layout,
    object::{self, Pending},
    stage::{self, side},
    table,
};

#[derive(Default)]
pub(crate) struct Tally {
    pub(crate) files: u64,
    pub(crate) bytes: u64,
    pub(crate) skipped: u64,
}

fn skipped(name: &str, skip: &[&str]) -> bool {
    skip.iter().any(|pattern| {
        if let Some(suffix) = pattern.strip_prefix('*') {
            name.ends_with(suffix)
        } else if let Some(prefix) = pattern.strip_suffix('*') {
            name.starts_with(prefix)
        } else {
            name == *pattern
        }
    })
}

fn join(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        child.to_string()
    } else {
        format!("{parent}/{child}")
    }
}

fn offset(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| ErrorKind::InvalidInput.into())
}

fn length(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

/// Lists `(name, directory, file)` for one host directory.
async fn entries(directory: &str) -> Result<Vec<(String, bool, bool)>> {
    let mut output = Vec::new();
    let present = layout::list(directory, |name, is_directory, is_file| {
        if name != "." && name != ".." {
            output.push((name.to_string(), is_directory, is_file));
        }
    })
    .await?;
    present.then_some(output).ok_or_else(table::not_found)
}

/// One host file streamed into a staged object or read into its row: the
/// object for the batch (`None` when a fresh copy stands or the row
/// carries the bytes), its key, its size, the host modification time in
/// microseconds and the bytes of a file up to [`table::INLINE`] bytes.
struct Ingested {
    pending: Option<Pending>,
    key: String,
    size: u64,
    modified: i64,
    contents: Option<Vec<u8>>,
}

/// Reads one host file of up to [`table::INLINE`] bytes for its row, or
/// streams a larger one into the staged object `stem`, one part at a time.
async fn ingest(
    root: &str,
    source: &str,
    now: i64,
    stem: &str,
) -> Result<Ingested> {
    let file =
        File::open(&layout::path(source)?, FileOptions::default().read_only())
            .await?;
    let modified = object::modified(&file.metadata);
    let size = file.metadata.size;
    if size > 0 && size <= table::INLINE {
        let mut bytes = Vec::new();
        let read = object::read_fd(file.as_raw_fd(), 0, size, &mut bytes).await;
        let closed = file.close().await;
        if read? != size {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        closed?;
        let key = object::key(&bytes);
        return Ok(Ingested {
            pending: None,
            key,
            size,
            modified,
            contents: Some(bytes),
        });
    }
    let streamed = async {
        let mut stream = object::Stream::open(root, stem).await?;
        let filled = if file.metadata.size == 0 {
            drain(&file, &mut stream).await
        } else {
            parts(&file, &mut stream).await
        };
        match filled {
            Ok(()) => Ok(stream),
            Err(error) => {
                stream.discard().await;
                Err(error)
            }
        }
    }
    .await;
    let closed = file.close().await;
    let stream = match (streamed, closed) {
        (Ok(stream), Ok(())) => stream,
        (Ok(stream), Err(error)) => {
            stream.discard().await;
            return Err(error);
        }
        (Err(error), _) => return Err(error),
    };
    let (staged, key, size) = stream.finish();
    let pending = object::adopt(root, key.clone(), size, staged, now).await?;
    Ok(Ingested {
        pending,
        key,
        size,
        modified,
        contents: None,
    })
}

/// Streams the `metadata.size` bytes of `file` part by part.
async fn parts(file: &File, stream: &mut object::Stream) -> Result<()> {
    object::each_part(file, file.metadata.size, async |_, bytes| {
        stream.append(bytes).await
    })
    .await
}

/// Streams a file that reports a zero size, such as a kernel file, to its
/// end.
async fn drain(file: &File, stream: &mut object::Stream) -> Result<()> {
    let mut buffer = Vec::new();
    let mut done = 0u64;
    loop {
        buffer.clear();
        let received = builtins::pipe::pread(
            file.as_raw_fd(),
            offset(done)?,
            &mut buffer,
            65_536,
            true,
        )
        .await?;
        if received == 0 {
            return Ok(());
        }
        stream.append(&buffer).await?;
        done += received;
        if done > DRAIN {
            return Err(ErrorKind::FileTooLarge.into());
        }
    }
}

/// Copies `size` bytes of `source` into a file created at `staged`.
async fn copy(source: &File, staged: &str, size: u64) -> Result<()> {
    let target = File::create(&layout::path(staged)?, false).await?;
    let result = object::each_part(source, size, async |at, bytes| {
        if target.write_to(offset(at)?, bytes).await? != length(bytes) {
            return Err(ErrorKind::WriteZero.into());
        }
        Ok(())
    })
    .await;
    let closed = target.close().await;
    result?;
    closed
}

/// Returns the stored size when the row for `name` describes the host
/// file: same size and same modification time. Kernel files report a zero
/// size and load on every import.
async fn unchanged(
    root: &str,
    source: &str,
    name: &str,
) -> Result<Option<u64>> {
    let Some(row) = table::find(root, name, false).await? else {
        return Ok(None);
    };
    let metadata = builtins::fs::statx(&layout::path(source)?).await?;
    let current = metadata.size > 0
        && row.size == metadata.size
        && row.modified == object::modified(&metadata).div_euclid(1000);
    Ok(current.then_some(row.size))
}

/// Imports one batch of host files as one group commit: the unchanged
/// files stay, the others stream into staged objects side by side, and one
/// barrier makes every object and row durable. Answers the size of every
/// file; `remove` unlinks each host file once its row stands.
async fn import_batch(
    root: &str,
    files: &[(String, String)],
    remove: bool,
    now: i64,
) -> Result<Vec<u64>> {
    let mut sizes = alloc::vec![0u64; files.len()];
    let mut moving = Vec::with_capacity(files.len());
    if remove {
        moving.extend(0..files.len());
    } else {
        let standing = side(
            files.iter().map(|(path, name)| unchanged(root, path, name)),
            PARALLEL,
        )
        .await;
        for (index, outcome) in standing.into_iter().enumerate() {
            match outcome? {
                Some(size) => sizes[index] = size,
                None => moving.push(index),
            }
        }
    }
    let token = clock::token().await?;
    let streamed = side(
        moving.iter().map(|&index| {
            let stem = stage::stem(&token, 'o', index);
            async move { ingest(root, &files[index].0, now, &stem).await }
        }),
        PARALLEL,
    )
    .await;
    let mut objects: Vec<Pending> = Vec::with_capacity(streamed.len());
    let mut ingested = Vec::with_capacity(streamed.len());
    let mut failure = None;
    for (&index, outcome) in moving.iter().zip(streamed) {
        match outcome {
            Ok(mut file) => {
                sizes[index] = file.size;
                if let Some(pending) = file.pending.take() {
                    if objects.iter().any(|held| held.key == pending.key) {
                        pending.staged.discard().await;
                    } else {
                        objects.push(pending);
                    }
                }
                ingested.push((index, file));
            }
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    if let Some(error) = failure {
        for pending in objects {
            pending.staged.discard().await;
        }
        return Err(error);
    }
    let entries: Vec<group::Entry<'_>> = ingested
        .iter()
        .map(|(index, file)| group::Entry {
            name: &files[*index].1,
            key: file.key.clone(),
            size: file.size,
            modified: file.modified.div_euclid(1000),
            expected: None,
            keep: true,
            contents: file.contents.as_deref(),
        })
        .collect();
    if !entries.is_empty() {
        group::commit(root, &token, async { Ok(objects) }, &entries).await?;
    }
    if remove {
        let removed = side(
            files.iter().map(|(path, _)| async move {
                builtins::fs::unlink(&layout::path(path)?).await
            }),
            PARALLEL,
        )
        .await;
        removed.into_iter().collect::<Result<()>>()?;
    }
    Ok(sizes)
}

/// Copies a host file or directory tree into the table under `name`.
pub(crate) async fn import(
    root: &str,
    source: &str,
    name: &str,
    skip: &[&str],
    remove: bool,
    now: i64,
) -> Result<Tally> {
    let mut tally = Tally::default();
    let metadata = builtins::fs::statx(&layout::path(source)?).await?;
    if !metadata.is_dir() {
        let file = [(source.to_string(), layout::file(name)?.to_string())];
        tally.bytes =
            import_batch(root, &file, remove, now).await?.iter().sum();
        tally.files = 1;
        return Ok(tally);
    }
    let mut pending =
        alloc::vec![(source.to_string(), layout::directory(name)?.to_string())];
    let mut visited = Vec::new();
    while let Some((directory, prefix)) = pending.pop() {
        let mut files = Vec::new();
        for (entry, is_directory, is_file) in entries(&directory).await? {
            if skipped(&entry, skip) {
                tally.skipped += 1;
                continue;
            }
            let path = format!("{directory}/{entry}");
            if is_directory {
                pending.push((path, join(&prefix, &entry)));
            } else if is_file {
                files.push((path, join(&prefix, &entry)));
            } else {
                tally.skipped += 1;
            }
        }
        for batch in files.chunks(BATCH) {
            let sizes = import_batch(root, batch, remove, now).await?;
            tally.files += u64::try_from(sizes.len()).unwrap_or(u64::MAX);
            tally.bytes += sizes.iter().sum::<u64>();
        }
        visited.push(directory);
    }
    if remove {
        for directory in visited.iter().rev() {
            if let Err(error) =
                builtins::fs::rmdir(&layout::path(directory)?).await
            {
                ::wasm_direct_core::tracing::warn!(
                    "failed to remove a directory: {error}"
                );
            }
        }
    }
    Ok(tally)
}

/// Writes `bytes` into a file created at `staged`.
async fn put(staged: &str, bytes: &[u8]) -> Result<()> {
    let target = File::create(&layout::path(staged)?, false).await?;
    let written = target.write_to(0, bytes).await;
    let closed = target.close().await;
    if written? != length(bytes) {
        return Err(ErrorKind::WriteZero.into());
    }
    closed
}

async fn export_file(root: &str, name: &str, destination: &str) -> Result<u64> {
    let row = table::load(root, name, true).await?;
    let parent = destination
        .rsplit_once('/')
        .map_or(".", |(parent, _)| parent);
    layout::mkdir(parent).await?;
    let staged = format!("{parent}/.{}.tmp", clock::token().await?);
    let copied = match &row.contents {
        Some(contents) => put(&staged, contents).await,
        None => {
            let source = File::open(
                &layout::path(&layout::object(root, &row.object))?,
                FileOptions::default().read_only(),
            )
            .await?;
            let copied = copy(&source, &staged, source.metadata.size).await;
            let closed = source.close().await;
            copied.and(closed)
        }
    };
    if let Err(error) = copied {
        if let Err(error) = builtins::fs::unlink(&layout::path(&staged)?).await
        {
            ::wasm_direct_core::tracing::warn!(
                "failed to remove a staged file: {error}"
            );
        }
        return Err(error);
    }
    object::publish(&staged, destination).await?;
    Ok(row.size)
}

/// Copies a file or a directory of files from the table to a host path.
pub(crate) async fn export(
    root: &str,
    name: &str,
    destination: &str,
) -> Result<Tally> {
    let mut tally = Tally::default();
    if table::find(root, layout::file(name)?, false)
        .await?
        .is_some()
    {
        tally.bytes = export_file(root, name, destination).await?;
        tally.files = 1;
        return Ok(tally);
    }
    let mut pending = alloc::vec![(name.to_string(), destination.to_string())];
    while let Some((directory, target)) = pending.pop() {
        for (entry, is_directory) in table::children(root, &directory).await? {
            if is_directory {
                pending.push((
                    join(&directory, &entry),
                    format!("{target}/{entry}"),
                ));
            } else {
                tally.bytes += export_file(
                    root,
                    &join(&directory, &entry),
                    &format!("{target}/{entry}"),
                )
                .await?;
                tally.files += 1;
            }
        }
    }
    Ok(tally)
}

/// Reads the host file `path` in place to its end: a kernel or device
/// attribute, such as `/proc/meminfo`, that stays outside the table. A file
/// past `limit` bytes answers `FileTooLarge`.
pub async fn read_host(path: &str, limit: u64) -> Result<Vec<u8>> {
    let options = FileOptions::default().read_only();
    let fd = builtins::fs::open_file(&layout::path(path)?, options).await?;
    let mut bytes = Vec::new();
    let read =
        object::read_fd(fd.as_raw_fd(), 0, limit.saturating_add(1), &mut bytes)
            .await;
    let closed = fd.close().await;
    if read? > limit {
        return Err(ErrorKind::FileTooLarge.into());
    }
    closed?;
    Ok(bytes)
}

/// Writes `bytes` to the host file `path` in place with one write: a kernel
/// or device attribute, such as an LED trigger, that stays outside the
/// table.
pub async fn write_host(path: &str, bytes: &[u8]) -> Result<()> {
    let options = FileOptions::default().write_only();
    let fd = builtins::fs::open_file(&layout::path(path)?, options).await?;
    let written =
        builtins::pipe::write(bytes, fd.as_raw_fd(), length(bytes), false)
            .await;
    let closed = fd.close().await;
    if written? != length(bytes) {
        return Err(ErrorKind::WriteZero.into());
    }
    closed
}
