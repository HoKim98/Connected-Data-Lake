//! One Parquet row per user file at `table/<b>/<name>.parquet`, each name
//! segment inside its bucket directory `<b>`.

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{
    cell::{Cell, RefCell},
    cmp::Ordering,
    future::Future,
    pin::Pin,
    task::Poll,
};

use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{IntoRawFd, RawFd},
    fs::FileOptions,
    futures::{
        Stream, TryStreamExt,
        future::{join, poll_fn},
    },
    result::Result,
};

pub(crate) use crate::consts::table::INLINE;
use crate::consts::table::{ROW_READ, SCHEMA};
use crate::{
    layout, object,
    parquet::{self, Column, Plain},
    side,
    stage::{self, Hold, Staged},
};

pub(crate) struct Row {
    pub(crate) name: String,
    pub(crate) algorithm: String,
    pub(crate) object: String,
    pub(crate) size: u64,
    pub(crate) created: i64,
    pub(crate) modified: i64,
    /// The contents the row carries, `None` for contents under `objects/`.
    pub(crate) contents: Option<Vec<u8>>,
}

impl Row {
    fn encode(&self) -> Vec<u8> {
        self.encode_with(self.contents.as_deref())
    }

    /// The row file of this row carrying `contents`.
    pub(crate) fn encode_with(&self, contents: Option<&[u8]>) -> Vec<u8> {
        let size = i64::try_from(self.size).unwrap_or(i64::MAX);
        let mut columns = vec![
            Column::Text(vec![self.name.clone()]),
            Column::Text(vec![self.algorithm.clone()]),
            Column::Text(vec![self.object.clone()]),
            Column::Integer(vec![size]),
            Column::Integer(vec![self.created]),
            Column::Integer(vec![self.modified]),
        ];
        columns.extend(contents.map(Column::Blob));
        parquet::encode(&SCHEMA[..columns.len()], &columns, 1)
    }

    /// Reads a row file [`Row::encode`] wrote, in place: each value comes
    /// straight from its page, and the `name` column stays unread because
    /// the table path names the file; the carried contents get copied when
    /// `contents` asks for them. `None` for any other layout.
    fn read_fixed(bytes: &[u8], contents: bool) -> Option<Self> {
        let (
            [
                _,
                Plain::Text(algorithm),
                Plain::Text(object),
                Plain::Integer(size),
                Plain::Integer(created),
                Plain::Integer(modified),
                carried,
            ],
            count,
        ) = parquet::row(bytes, &SCHEMA)?
        else {
            return None;
        };
        if algorithm != object::ALGORITHM.as_bytes()
            || object.len() != 64
            || !object.iter().all(u8::is_ascii_hexdigit)
        {
            return None;
        }
        let carried = match (count, carried) {
            (6, _) => None,
            (7, Plain::Text(carried))
                if u64::try_from(carried.len()).ok()?
                    == size.cast_unsigned() =>
            {
                contents.then(|| carried.to_vec())
            }
            _ => return None,
        };
        Some(Self {
            name: String::new(),
            algorithm: String::from(object::ALGORITHM),
            object: String::from(core::str::from_utf8(object).ok()?),
            size: size.cast_unsigned(),
            created,
            modified,
            contents: carried,
        })
    }

    fn decode(bytes: &[u8], contents: bool) -> Result<Self> {
        if let Some(row) = Self::read_fixed(bytes, contents) {
            return Ok(row);
        }
        let mut row = Self {
            name: String::new(),
            algorithm: String::new(),
            object: String::new(),
            size: 0,
            created: 0,
            modified: 0,
            contents: None,
        };
        let text = |mut values: Vec<Vec<u8>>| {
            String::from_utf8(values.pop().unwrap_or_default())
        };
        for (name, column) in parquet::decode(bytes)? {
            match (name.as_str(), column) {
                ("name", Column::Blobs(values)) => row.name = text(values)?,
                ("algorithm", Column::Blobs(values)) => {
                    row.algorithm = text(values)?
                }
                ("object", Column::Blobs(values)) => row.object = text(values)?,
                ("contents", Column::Blobs(mut values)) => {
                    row.contents = values.pop()
                }
                ("size", Column::Integer(values)) => {
                    row.size = values
                        .first()
                        .copied()
                        .unwrap_or_default()
                        .cast_unsigned();
                }
                ("created", Column::Integer(values)) => {
                    row.created = values.first().copied().unwrap_or_default();
                }
                ("modified", Column::Integer(values)) => {
                    row.modified = values.first().copied().unwrap_or_default();
                }
                _ => {}
            }
        }
        if row.algorithm != object::ALGORITHM
            || row.object.len() != 64
            || !row.object.bytes().all(|byte| byte.is_ascii_hexdigit())
            || row.contents.as_ref().is_some_and(|contents| {
                u64::try_from(contents.len()).ok() != Some(row.size)
            })
        {
            bail!(InvalidData, "table row names no stored object");
        }
        Ok(row)
    }

    /// Describes the row under the name the caller asked for: the table path
    /// is the authoritative name.
    pub(crate) fn json(&self, name: &str) -> Value {
        json!({
            "name": name,
            "algorithm": self.algorithm,
            "object": self.object,
            "size": self.size,
            "created": self.created,
            "modified": self.modified,
        })
    }
}

/// Reads the row stored for `name`, with its carried contents when
/// `contents` asks for them.
pub(crate) async fn load(
    root: &str,
    name: &str,
    contents: bool,
) -> Result<Row> {
    load_path(&layout::row(root, name), contents).await
}

/// Reads a whole row file through an open descriptor: one read of
/// [`ROW_READ`] bytes, and another one only while each read fills its
/// span.
async fn row_bytes(fd: RawFd) -> Result<Vec<u8>> {
    let mut bytes =
        Vec::with_capacity(usize::try_from(ROW_READ).unwrap_or_default());
    loop {
        let position =
            i64::try_from(bytes.len()).map_err(|_| ErrorKind::InvalidData)?;
        if builtins::pipe::pread(fd, position, &mut bytes, ROW_READ, false)
            .await?
            < ROW_READ
        {
            return Ok(bytes);
        }
    }
}

async fn open_row(path: &str) -> Result<RawFd> {
    let fd = builtins::fs::open_file(
        &layout::path(path)?,
        FileOptions::default().read_only(),
    )
    .await?;
    Ok(fd.into_raw_fd())
}

/// Reads the row stored at one table path, with its carried contents when
/// `contents` asks for them.
pub(crate) async fn load_path(path: &str, contents: bool) -> Result<Row> {
    let fd = open_row(path).await?;
    let bytes = row_bytes(fd).await;
    let closed = builtins::pipe::close(fd).await;
    let bytes = bytes?;
    closed?;
    Row::decode(&bytes, contents)
}

/// Reads the row stored for `name` with its carried contents and runs
/// `then` on it while the row file closes.
pub(crate) async fn load_then<T, F>(
    root: &str,
    name: &str,
    then: impl FnOnce(Row) -> F,
) -> Result<T>
where
    F: core::future::Future<Output = Result<T>>,
{
    let fd = open_row(&layout::row(root, name)).await?;
    let bytes = row_bytes(fd).await;
    let (closed, result) = join(builtins::pipe::close(fd), async {
        then(Row::decode(&bytes?, true)?).await
    })
    .await;
    let value = result?;
    closed?;
    Ok(value)
}

/// Reads the row stored for `name`, or `None` for an absent row; the
/// carried contents come along when `contents` asks for them.
pub(crate) async fn find(
    root: &str,
    name: &str,
    contents: bool,
) -> Result<Option<Row>> {
    match load(root, name, contents).await {
        Ok(row) => Ok(Some(row)),
        Err(error) if layout::missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Publishes the row for `row.name` as a group commit of its own: one
/// fsync, then one rename.
pub(crate) async fn store(root: &str, row: &Row) -> Result<()> {
    let token = crate::clock::token().await?;
    let staged = Staged::write(
        &layout::holder(root, &row.name),
        &stage::stem(&token, 'r', 0),
        &row.encode(),
        Hold::Open,
    )
    .await?;
    object::commit(
        root,
        Vec::new(),
        vec![(staged, layout::row(root, &row.name))],
    )
    .await
}

/// The 32 bucket directories of the table directory `directory`.
fn buckets(root: &str, directory: &str) -> (String, Vec<String>) {
    let base = layout::table(root, directory);
    let buckets = layout::BUCKETS
        .iter()
        .map(|bucket| format!("{base}/{}", char::from(*bucket)))
        .collect();
    (base, buckets)
}

/// The first eight bytes of a name as one big-endian number, zeros past its
/// end. Every byte of a file name is above zero, so two names whose numbers
/// differ stand in the byte order of their numbers.
fn lead(name: &[u8]) -> u64 {
    let mut head = [0u8; 8];
    let count = name.len().min(8);
    head[..count].copy_from_slice(&name[..count]);
    u64::from_be_bytes(head)
}

/// Byte order of two names: their leading numbers settle it, and equal
/// leading numbers fall back to the whole bytes.
fn by_name(left: &[u8], right: &[u8]) -> Ordering {
    lead(left).cmp(&lead(right)).then_with(|| left.cmp(right))
}

/// The outputs of the bucket listings `futures` in order, all of them
/// awaited side by side, or the first error in that order. A host listing
/// hands over one entry per scheduler pass and wakes the task for it; a turn
/// in which the task takes entries (`taken` grows) ends with the task queued
/// again, right behind the host listings those entries woke, so the next
/// pass finds the next entry of every bucket in place. A listing thus takes
/// one pass per entry of its longest bucket, and a thread that serves other
/// requests as well gives it one turn per pass.
async fn listed<T, F, I>(futures: I, taken: &Cell<usize>) -> Result<Vec<T>>
where
    F: Future<Output = Result<T>>,
    I: Iterator<Item = F> + Unpin,
{
    let mut outputs = side::Ordered::new(futures, layout::BUCKETS.len());
    let mut values = Vec::new();
    poll_fn(|cx| {
        let before = taken.get();
        loop {
            match Pin::new(&mut outputs).poll_next(cx) {
                Poll::Ready(Some(Ok(value))) => values.push(value),
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => {
                    if taken.get() != before {
                        cx.waker().wake_by_ref();
                    }
                    return Poll::Pending;
                }
            }
        }
    })
    .await?;
    Ok(values)
}

/// Lists the table directory `directory` as `(name, is_directory)` sorted by
/// name: subdirectories and the stems of rows, gathered from its 32 buckets
/// listed side by side. A directory whose every bucket is absent answers
/// through its own entry: empty when it stands, `NotFound` otherwise.
pub(crate) async fn children(
    root: &str,
    directory: &str,
) -> Result<Vec<(String, bool)>> {
    let (base, buckets) = buckets(root, directory);
    let taken = Cell::new(0);
    let lists =
        listed(buckets.iter().map(|bucket| members(bucket, &taken)), &taken)
            .await?;
    if lists.iter().all(Option::is_none) {
        builtins::fs::statx(&layout::path(&base)?).await?;
    }
    let mut entries: Vec<(String, bool)> =
        lists.into_iter().flatten().flatten().collect();
    entries.sort_unstable_by(|left, right| {
        by_name(left.0.as_bytes(), right.0.as_bytes())
            .then_with(|| left.1.cmp(&right.1))
    });
    Ok(entries)
}

/// The entries of one bucket, `None` when the bucket is absent; `taken`
/// counts every entry the listing hands over.
async fn members(
    bucket: &str,
    taken: &Cell<usize>,
) -> Result<Option<Vec<(String, bool)>>> {
    let mut listing =
        match builtins::fs_stream::listdir(&layout::path(bucket)?).await {
            Ok(listing) => listing,
            Err(error) if layout::missing(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
    let mut entries = Vec::new();
    while let Some(entry) = listing.try_next().await? {
        taken.set(taken.get() + 1);
        let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
        let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
        if name == "."
            || name == ".."
            || (name.starts_with('.') && name.ends_with(".tmp"))
        {
            continue;
        }
        if entry.is_dir() {
            entries.push((name.to_string(), true));
        } else if let Some(stem) = name.strip_suffix(layout::SUFFIX)
            && !stem.is_empty()
        {
            entries.push((stem.to_string(), false));
        }
    }
    Ok(Some(entries))
}

/// The row stems of one table directory in listing order, packed into one
/// buffer: stem `i` ends at `ends[i]` and starts where stem `i - 1` ends.
#[derive(Default)]
pub(crate) struct Stems {
    bytes: Vec<u8>,
    ends: Vec<usize>,
}

impl Stems {
    fn push(&mut self, stem: &str) {
        self.bytes.extend_from_slice(stem.as_bytes());
        self.ends.push(self.bytes.len());
    }

    /// How many stems the directory holds.
    pub(crate) fn len(&self) -> usize {
        self.ends.len()
    }

    fn get(&self, index: usize) -> &[u8] {
        let start = index.checked_sub(1).map_or(0, |before| self.ends[before]);
        &self.bytes[start..self.ends[index]]
    }

    fn text(&self, index: usize) -> Result<String> {
        Ok(core::str::from_utf8(self.get(index))
            .map_err(|_| ErrorKind::InvalidData)?
            .into())
    }

    /// Each stem's leading number beside its position.
    fn keys(&self) -> Vec<(u64, usize)> {
        (0..self.len())
            .map(|index| (lead(self.get(index)), index))
            .collect()
    }

    fn order(&self, left: &(u64, usize), right: &(u64, usize)) -> Ordering {
        left.0
            .cmp(&right.0)
            .then_with(|| self.get(left.1).cmp(self.get(right.1)))
    }

    /// Every stem in byte order.
    pub(crate) fn sorted(&self) -> Result<Vec<String>> {
        let mut keys = self.keys();
        keys.sort_unstable_by(|left, right| self.order(left, right));
        keys.iter().map(|(_, index)| self.text(*index)).collect()
    }

    /// The stems at byte-order positions `start..start + count`, clamped to
    /// the stems at hand. Two selections bound the window, so only the
    /// window itself gets sorted.
    pub(crate) fn window(
        &self,
        start: usize,
        count: usize,
    ) -> Result<Vec<String>> {
        let total = self.len();
        let start = start.min(total);
        let end = start + count.min(total - start);
        if start == end {
            return Ok(Vec::new());
        }
        let mut keys = self.keys();
        if start > 0 {
            keys.select_nth_unstable_by(start, |left, right| {
                self.order(left, right)
            });
        }
        let rest = &mut keys[start..];
        if end - start < rest.len() {
            rest.select_nth_unstable_by(end - start, |left, right| {
                self.order(left, right)
            });
        }
        let window = &mut keys[start..end];
        window.sort_unstable_by(|left, right| self.order(left, right));
        window.iter().map(|(_, index)| self.text(*index)).collect()
    }
}

/// The row stems of the table directory `directory`, gathered from its 32
/// buckets listed side by side. A directory whose every bucket is absent
/// answers through its own entry: empty when it stands, `NotFound`
/// otherwise.
pub(crate) async fn stems(root: &str, directory: &str) -> Result<Stems> {
    let (base, buckets) = buckets(root, directory);
    let stems = RefCell::new(Stems::default());
    let taken = Cell::new(0);
    let present = listed(
        buckets
            .iter()
            .map(|bucket| bucket_stems(bucket, &stems, &taken)),
        &taken,
    )
    .await?;
    if !present.contains(&true) {
        builtins::fs::statx(&layout::path(&base)?).await?;
    }
    Ok(stems.into_inner())
}

/// Adds the row stems of one bucket to `stems`; `false` when the bucket is
/// absent. Each stem goes straight into the common buffer, and `taken`
/// counts every entry the listing hands over.
async fn bucket_stems(
    bucket: &str,
    stems: &RefCell<Stems>,
    taken: &Cell<usize>,
) -> Result<bool> {
    let mut listing =
        match builtins::fs_stream::listdir(&layout::path(bucket)?).await {
            Ok(listing) => listing,
            Err(error) if layout::missing(&error) => return Ok(false),
            Err(error) => return Err(error),
        };
    while let Some(entry) = listing.try_next().await? {
        taken.set(taken.get() + 1);
        let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
        let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
        if entry.is_dir() || (name.starts_with('.') && name.ends_with(".tmp")) {
            continue;
        }
        if let Some(stem) = name.strip_suffix(layout::SUFFIX)
            && !stem.is_empty()
        {
            stems.borrow_mut().push(stem);
        }
    }
    Ok(true)
}

pub(crate) fn not_found() -> wasm_direct_core::error::Error {
    ErrorKind::NotFound.into()
}
