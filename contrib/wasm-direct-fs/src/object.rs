//! Content-addressed objects named by the SHA-256 of their bytes.

use alloc::{string::String, vec::Vec};

use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fd::{IntoRawFd, RawFd},
    fs::{File, FileMetadata, FileOptions},
    futures::future::join,
    result::Result,
};

pub(crate) use crate::consts::object::{ALGORITHM, PART, RETAIN, WIDTH};
use crate::consts::object::{OVERLAP, RESERVE, STALE};
use crate::{
    clock,
    key::ContentKey,
    layout,
    lock::Lock,
    stage::{Hold, Staged, settle, side},
};

/// Whether `key` has the form of an object key: 64 hex digits.
pub(crate) fn is_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn key(bytes: &[u8]) -> String {
    clock::hex(&ContentKey::of(bytes))
}

pub(crate) fn modified(metadata: &FileMetadata) -> i64 {
    metadata.mtime.secs * 1_000_000 + i64::from(metadata.mtime.nsecs / 1000)
}

/// Moves a written file over its destination with one rename; a failed
/// move removes the file.
pub(crate) async fn publish(staged: &str, destination: &str) -> Result<()> {
    if let Err(error) = layout::relocate(staged, destination).await {
        if let Err(error) = builtins::fs::unlink(&layout::path(staged)?).await {
            ::wasm_direct_core::tracing::warn!(
                "failed to remove a staged file: {error}"
            );
        }
        return Err(error);
    }
    Ok(())
}

/// How the object `key` of `length` bytes stands: `None` for a copy written
/// inside the `STALE` window, which a write reuses, `Some(true)` for an
/// older or different copy, `Some(false)` for an absent one.
async fn standing(
    root: &str,
    key: &str,
    length: u64,
    now: i64,
) -> Result<Option<bool>> {
    match builtins::fs::statx(&layout::path(&layout::object(root, key))?).await
    {
        Ok(metadata)
            if metadata.size == length && now - modified(&metadata) < STALE =>
        {
            Ok(None)
        }
        Ok(_) => Ok(Some(true)),
        Err(error) if layout::missing(&error) => Ok(Some(false)),
        Err(error) => Err(error),
    }
}

/// A staged object waiting for the barrier of its batch. `stale` names an
/// older copy under its key, which the publish replaces under the shard
/// lock that `collect` takes as well.
pub(crate) struct Pending {
    pub(crate) key: String,
    pub(crate) staged: Staged,
    stale: bool,
}

impl Pending {
    async fn publish(self, root: &str) -> Result<()> {
        let destination = layout::object(root, &self.key);
        if !self.stale {
            return self.staged.publish(&destination).await;
        }
        let lock = match Lock::directory(&layout::shard(root, &self.key)).await
        {
            Ok(lock) => lock,
            Err(error) => {
                self.staged.discard().await;
                return Err(error);
            }
        };
        let result = self.staged.publish(&destination).await;
        let released = lock.release().await;
        result?;
        released
    }
}

/// Stages `bytes` under their `key` in its shard as the file `stem`, or
/// answers `None` when a fresh copy stands. Up to [`OVERLAP`] bytes, the
/// look at the standing copy and the staged write run side by side, and a
/// fresh copy removes the staged file. `hold` treats the descriptor.
pub(crate) async fn prepare(
    root: &str,
    key: String,
    bytes: &[u8],
    now: i64,
    stem: &str,
    hold: Hold,
) -> Result<Option<Pending>> {
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let shard = layout::shard(root, &key);
    if length > OVERLAP {
        let Some(stale) = standing(root, &key, length, now).await? else {
            return Ok(None);
        };
        let staged = Staged::write(&shard, stem, bytes, hold).await?;
        return Ok(Some(Pending { key, staged, stale }));
    }
    let (standing, staged) = join(
        standing(root, &key, length, now),
        Staged::write(&shard, stem, bytes, hold),
    )
    .await;
    match (standing, staged) {
        (Ok(Some(stale)), Ok(staged)) => {
            Ok(Some(Pending { key, staged, stale }))
        }
        (Ok(None), Ok(staged)) => {
            staged.discard().await;
            Ok(None)
        }
        (Err(error), Ok(staged)) => {
            staged.discard().await;
            Err(error)
        }
        (_, Err(error)) => Err(error),
    }
}

/// Keeps a streamed object of `size` bytes for its batch, or removes it
/// when a fresh copy stands under its key.
pub(crate) async fn adopt(
    root: &str,
    key: String,
    size: u64,
    staged: Staged,
    now: i64,
) -> Result<Option<Pending>> {
    match standing(root, &key, size, now).await {
        Ok(Some(stale)) => Ok(Some(Pending { key, staged, stale })),
        Ok(None) => {
            staged.discard().await;
            Ok(None)
        }
        Err(error) => {
            staged.discard().await;
            Err(error)
        }
    }
}

/// One object written part by part into a staged file under `objects/`,
/// its key running alongside, so memory holds one part.
pub(crate) struct Stream {
    staged: Staged,
    context: ContentKey,
    size: u64,
}

impl Stream {
    /// Opens the staged file `stem` under `objects/`.
    pub(crate) async fn open(root: &str, stem: &str) -> Result<Self> {
        Ok(Self {
            staged: Staged::create(&layout::join(root, "objects", ""), stem)
                .await?,
            context: ContentKey::new(),
            size: 0,
        })
    }

    /// Appends the next part.
    pub(crate) async fn append(&mut self, bytes: &[u8]) -> Result<()> {
        self.context.update(bytes);
        self.staged.write_at(self.size, bytes).await?;
        self.size += u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        Ok(())
    }

    /// The staged file with the key and size of its bytes.
    pub(crate) fn finish(self) -> (Staged, String, u64) {
        (self.staged, clock::hex(&self.context.finish()), self.size)
    }

    pub(crate) async fn discard(self) {
        self.staged.discard().await;
    }
}

/// The group commit of one batch: one barrier makes every staged object
/// and row durable, then the objects get published, then the rows, each
/// with one rename. The caller holds the lock of every table directory a
/// row lands in. A failure removes every staged file it leaves unpublished.
pub(crate) async fn commit(
    root: &str,
    objects: Vec<Pending>,
    rows: Vec<(Staged, String)>,
) -> Result<()> {
    let settled = settle(
        objects
            .iter()
            .map(|pending| &pending.staged)
            .chain(rows.iter().map(|(staged, _)| staged)),
    )
    .await;
    if let Err(error) = settled {
        for pending in objects {
            pending.staged.discard().await;
        }
        for (staged, _) in rows {
            staged.discard().await;
        }
        return Err(error);
    }
    let published: Result<()> = side(
        objects.into_iter().map(|pending| pending.publish(root)),
        WIDTH,
    )
    .await
    .into_iter()
    .collect();
    if let Err(error) = published {
        for (staged, _) in rows {
            staged.discard().await;
        }
        return Err(error);
    }
    side(
        rows.into_iter().map(|(staged, destination)| async move {
            staged.publish(&destination).await
        }),
        WIDTH,
    )
    .await
    .into_iter()
    .collect()
}

/// Reads `length` bytes of the object `key` from `offset`, clamped to its
/// `size` from the table row: one open and one read per [`PART`], the table
/// row standing in for a metadata call.
pub(crate) async fn read_known(
    root: &str,
    key: &str,
    size: u64,
    offset: u64,
    length: Option<u64>,
) -> Result<Vec<u8>> {
    let start = offset.min(size);
    let count = length.map_or(size - start, |length| length.min(size - start));
    let mut bytes = Vec::new();
    if count == 0 {
        return Ok(bytes);
    }
    // The row names the size, so the whole room comes in one reservation and
    // the reads land in place with zero regrowth copies.
    bytes
        .try_reserve_exact(
            usize::try_from(count).map_err(|_| ErrorKind::OutOfMemory)?,
        )
        .map_err(|_| ErrorKind::OutOfMemory)?;
    if read_into(root, key, start, count, &mut bytes).await? != count {
        bail!(UnexpectedEof, "object ended before its row size");
    }
    Ok(bytes)
}

/// Appends up to `length` bytes of the object `key` from `offset` to
/// `buffer` and answers how many it appended: fewer at the end of the
/// object.
pub(crate) async fn read_into(
    root: &str,
    key: &str,
    offset: u64,
    length: u64,
    buffer: &mut Vec<u8>,
) -> Result<u64> {
    let fd = builtins::fs::open_file(
        &layout::path(&layout::object(root, key))?,
        FileOptions::default().read_only(),
    )
    .await?
    .into_raw_fd();
    let result = read_fd(fd, offset, length, buffer).await;
    let closed = builtins::pipe::close(fd).await;
    let done = result?;
    closed?;
    Ok(done)
}

/// Appends up to `length` bytes of the open file `fd` from `offset` to
/// `buffer`, one [`PART`] per read, and answers how many it appended.
pub(crate) async fn read_fd(
    fd: RawFd,
    offset: u64,
    length: u64,
    buffer: &mut Vec<u8>,
) -> Result<u64> {
    buffer
        .try_reserve_exact(
            usize::try_from(length.min(RESERVE)).unwrap_or_default(),
        )
        .map_err(|_| ErrorKind::OutOfMemory)?;
    let mut done = 0u64;
    while done < length {
        let position = i64::try_from(offset + done)
            .map_err(|_| ErrorKind::InvalidInput)?;
        let received = builtins::pipe::pread(
            fd,
            position,
            buffer,
            PART.min(length - done),
            false,
        )
        .await?;
        if received == 0 {
            break;
        }
        done += received;
    }
    Ok(done)
}

/// Reads the first `size` bytes of `file` one [`PART`] at a time through
/// one reused buffer and hands each part to `part` with its offset, in
/// order.
pub(crate) async fn each_part(
    file: &File,
    size: u64,
    mut part: impl AsyncFnMut(u64, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut buffer =
        Vec::with_capacity(usize::try_from(PART.min(size)).unwrap_or_default());
    let mut done = 0u64;
    while done < size {
        buffer.clear();
        let position =
            i64::try_from(done).map_err(|_| ErrorKind::InvalidInput)?;
        let received = file
            .read_buf(&mut buffer, position, PART.min(size - done))
            .await?;
        if received == 0 {
            bail!(UnexpectedEof, "file ended early");
        }
        part(done, &buffer).await?;
        done += received;
    }
    Ok(())
}

/// Hands the bytes of the object `key` to `visit` one part of at most
/// [`PART`] bytes at a time, in order, through one reused buffer; answers
/// the number of bytes read.
pub(crate) async fn read_parts(
    root: &str,
    key: &str,
    visit: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<u64> {
    let file = File::open(
        &layout::path(&layout::object(root, key))?,
        FileOptions::default().read_only(),
    )
    .await?;
    let size = file.metadata.size;
    let result = each_part(&file, size, async |_, bytes| visit(bytes)).await;
    let closed = file.close().await;
    result?;
    closed?;
    Ok(size)
}

/// Removes one unreferenced object whose mtime precedes `before`.
pub(crate) async fn remove(root: &str, key: &str, before: i64) -> Result<u64> {
    let lock = Lock::directory(&layout::shard(root, key)).await?;
    let result = async {
        let path = layout::path(&layout::object(root, key))?;
        let metadata = builtins::fs::statx(&path).await?;
        if modified(&metadata) >= before {
            return Ok(0);
        }
        builtins::fs::unlink(&path).await?;
        Ok::<_, Error>(metadata.size)
    }
    .await;
    let released = lock.release().await;
    let freed = result?;
    released?;
    Ok(freed)
}
