//! Streamed PCD1 snapshots: read, written and merged row by row, so a
//! relation larger than memory passes through a fixed buffer.
//!
//! A snapshot is a delta of upserts alone whose rows run in `(side, id)`
//! order, left rows first, each identity once. [`Reader`] answers the rows of
//! one snapshot in that order and answers an error for any other order,
//! [`Writer`] writes them and patches the row count into the header once the
//! last row is written, [`scan`] answers the header and the row counts of a
//! snapshot file, and [`merge`] streams one snapshot and one delta into the
//! snapshot after the delta.

use alloc::collections::BTreeMap;
use std::{
    fs::{self, File},
    io::{BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
};

use ::wasm_direct_core::{
    error::bail, primitive::U64Primitive, result::Result,
};

use crate::{
    consts::{
        engine::{COUNT_OFFSET, HEADER_BYTES, UPSERT_BYTES},
        files::STREAM_BUFFER,
    },
    engine::{self, Change, Delta, Header, Row, Side, Store},
    files,
    workload::Extent,
};

/// The header and row counts of one snapshot.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Metadata {
    /// The committed header.
    pub header: Header,
    /// Left rows.
    pub left: u64,
    /// Right rows.
    pub right: u64,
}

impl Metadata {
    /// Answers every row of both relations.
    #[inline]
    pub const fn rows(&self) -> u64 {
        self.left.saturating_add(self.right)
    }

    /// Answers the row counts as an [`Extent`].
    #[inline]
    pub const fn extent(&self) -> Extent {
        Extent {
            left: self.left,
            right: self.right,
        }
    }

    /// Answers the encoded bytes of a snapshot of these rows.
    #[inline]
    pub fn bytes(&self) -> u64 {
        self.rows()
            .saturating_mul(UPSERT_BYTES.to_u64())
            .saturating_add(HEADER_BYTES.to_u64())
    }
}

/// The rows of one snapshot, in order.
#[derive(Debug)]
pub struct Reader<R> {
    inner: R,
    header: Header,
    declared: u64,
    read: u64,
    previous: Option<(Side, u64)>,
}

impl<R: Read> Reader<R> {
    /// Reads the header of one snapshot.
    pub fn new(mut inner: R) -> Result<Self> {
        let mut bytes = [0; HEADER_BYTES];
        inner.read_exact(&mut bytes)?;
        let (header, declared) = Header::decode(&bytes)?;
        Ok(Self {
            inner,
            header,
            declared,
            read: 0,
            previous: None,
        })
    }

    /// Answers the committed header.
    #[inline]
    pub const fn header(&self) -> Header {
        self.header
    }

    /// Answers the rows the header declares.
    #[inline]
    pub const fn declared(&self) -> u64 {
        self.declared
    }

    /// Answers the next row, or `None` past the last one.
    pub fn next_row(&mut self) -> Result<Option<(Side, Row)>> {
        if self.read == self.declared {
            return Ok(None);
        }
        let mut bytes = [0; UPSERT_BYTES];
        self.inner.read_exact(&mut bytes)?;
        let (side, row) = engine::decode_upsert(&bytes)?;
        let identity = (side, row.id);
        if self.previous.is_some_and(|previous| previous >= identity) {
            bail!(
                InvalidData,
                "snapshot row {identity:?} after {:?}",
                self.previous,
            )
        }
        self.previous = Some(identity);
        self.read = self.read.saturating_add(1);
        Ok(Some((side, row)))
    }

    /// Ends the snapshot and answers its reader; bytes past the declared
    /// rows are an error.
    pub fn finish(mut self) -> Result<R> {
        if self.read != self.declared {
            bail!(
                InvalidData,
                "{} of {} snapshot rows read",
                self.read,
                self.declared,
            )
        }
        let mut trailing = [0];
        if self.inner.read(&mut trailing)? != 0 {
            bail!(InvalidData, "bytes trail the snapshot")
        }
        Ok(self.inner)
    }
}

/// A snapshot being written row by row.
#[derive(Debug)]
pub struct Writer<W> {
    inner: W,
    start: u64,
    metadata: Metadata,
    previous: Option<(Side, u64)>,
}

impl<W: Write + Seek> Writer<W> {
    /// Writes the header of a snapshot at `header`.
    pub fn new(mut inner: W, header: Header) -> Result<Self> {
        let start = inner.stream_position()?;
        inner.write_all(&header.encode(0))?;
        Ok(Self {
            inner,
            start,
            metadata: Metadata {
                header,
                left: 0,
                right: 0,
            },
            previous: None,
        })
    }

    /// Writes the next row; rows run in `(side, id)` order.
    pub fn row(&mut self, side: Side, row: &Row) -> Result<()> {
        let identity = (side, row.id);
        if self.previous.is_some_and(|previous| previous >= identity) {
            bail!(
                InvalidInput,
                "snapshot row {identity:?} after {:?}",
                self.previous,
            )
        }
        self.previous = Some(identity);
        self.inner.write_all(&engine::encode_upsert(side, row))?;
        let count = match side {
            Side::Left => &mut self.metadata.left,
            Side::Right => &mut self.metadata.right,
        };
        *count = count.saturating_add(1);
        Ok(())
    }

    /// Patches the row count into the header and answers the metadata.
    pub fn finish(mut self) -> Result<Metadata> {
        let end = self.inner.stream_position()?;
        let at = self.start.saturating_add(COUNT_OFFSET.to_u64());
        self.inner.seek(SeekFrom::Start(at))?;
        self.inner.write_all(&self.metadata.rows().to_le_bytes())?;
        self.inner.seek(SeekFrom::Start(end))?;
        self.inner.flush()?;
        Ok(self.metadata)
    }
}

/// Answers the metadata of one snapshot file, reading every row.
///
/// The file length equals the length its row count implies, every row
/// follows the snapshot order, and every null key encodes as zero.
pub fn scan(path: &Path) -> Result<Metadata> {
    let file = File::open(path)?;
    let length = file.metadata()?.len();
    let mut reader =
        Reader::new(BufReader::with_capacity(STREAM_BUFFER, file))?;
    let mut metadata = Metadata {
        header: reader.header(),
        left: 0,
        right: 0,
    };
    let declared = reader
        .declared()
        .checked_mul(UPSERT_BYTES.to_u64())
        .and_then(|bytes| bytes.checked_add(HEADER_BYTES.to_u64()));
    if declared != Some(length) {
        bail!(
            InvalidData,
            "{} holds {length} bytes for {} rows",
            path.display(),
            reader.declared(),
        )
    }
    while let Some((side, _)) = reader.next_row()? {
        let count = match side {
            Side::Left => &mut metadata.left,
            Side::Right => &mut metadata.right,
        };
        *count = count.saturating_add(1);
    }
    reader.finish()?;
    Ok(metadata)
}

/// Publishes the relations of `store` as a new snapshot file at `path`.
pub fn publish_store(path: &Path, store: &Store) -> Result<Metadata> {
    files::publish(path, |out| {
        let mut writer = Writer::new(out, store.header)?;
        for row in store.left.rows() {
            writer.row(Side::Left, row)?;
        }
        for row in store.right.rows() {
            writer.row(Side::Right, row)?;
        }
        writer.finish()
    })
}

/// What one [`merge`] wrote.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Merged {
    /// The metadata of the new snapshot.
    pub metadata: Metadata,
    /// Distinct identities the delta changed.
    pub changes: u64,
    /// Bytes of the source snapshot.
    pub source_bytes: u64,
    /// Bytes of the new snapshot.
    pub output_bytes: u64,
}

/// Streams the snapshot at `input` and `delta` into a new snapshot published
/// at `output`.
///
/// The delta holds at most `limit` changes and its header follows the
/// snapshot header. Its changes collapse to the last change of each
/// identity, so the merge holds the delta and two rows in memory.
pub fn merge(
    input: &Path,
    delta: &Delta,
    output: &Path,
    limit: usize,
) -> Result<Merged> {
    if delta.changes.len() > limit {
        bail!(
            QuotaExceeded,
            "{} changes over the merge limit {limit}",
            delta.changes.len(),
        )
    }
    let file = File::open(input)?;
    let source_bytes = file.metadata()?.len();
    let mut reader =
        Reader::new(BufReader::with_capacity(STREAM_BUFFER, file))?;
    if !reader.header().leads_to(&delta.header) {
        bail!(
            InvalidData,
            "delta {:?} after snapshot {:?}",
            delta.header,
            reader.header(),
        )
    }
    let mut pending = BTreeMap::new();
    for change in &delta.changes {
        let row = match *change {
            Change::Upsert { row, .. } => Some(row),
            Change::Delete { .. } => None,
        };
        pending.insert(change.identity(), row);
    }
    let changes = pending.len().to_u64();
    let mut pending = pending.into_iter().peekable();
    let metadata = files::publish(output, |out| {
        let mut writer = Writer::new(out, delta.header)?;
        while let Some((side, row)) = reader.next_row()? {
            let identity = (side, row.id);
            while let Some(((changed, _), update)) =
                pending.next_if(|&(changed, _)| changed < identity)
            {
                if let Some(update) = update {
                    writer.row(changed, &update)?;
                }
            }
            match pending.next_if(|&(changed, _)| changed == identity) {
                Some((_, Some(update))) => writer.row(side, &update)?,
                Some((_, None)) => {}
                None => writer.row(side, &row)?,
            }
        }
        reader.finish()?;
        for ((side, _), update) in pending {
            if let Some(update) = update {
                writer.row(side, &update)?;
            }
        }
        writer.finish()
    })?;
    Ok(Merged {
        metadata,
        changes,
        source_bytes,
        output_bytes: fs::metadata(output)?.len(),
    })
}
