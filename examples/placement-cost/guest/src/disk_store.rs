//! A single-writer disk store: the relations in one snapshot file that each
//! delta streams into, so the base relations stay on disk.
//!
//! A commit publishes the delta as a journal segment first, then merges it
//! into a new snapshot ([`crate::snapshot::merge`]), renames that over
//! `snapshot.pcd` and syncs the directory before it acknowledges. Opening the
//! store replays every published segment past the snapshot, so a commit an
//! interruption left between its segment and its merge completes on the
//! next open. The journal keeps the segments its [`Retention`] allows and
//! always the last one.
//!
//! Installing a streamed snapshot opens a new journal epoch: the store first
//! publishes `install-sequence`, then renames the snapshot in, then removes
//! the segments the snapshot covers and the marker. An open that finds the
//! marker finishes that removal once the snapshot reached the marked
//! sequence.

use alloc::{boxed::Box, vec::Vec};
use std::{
    fs::{self, File},
    io::{self, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use ::wasm_direct_core::{
    error::bail, primitive::U64Primitive, result::Result,
};

use crate::{
    consts::{
        disk_store::{CHANGE_LIMIT, DELTA_LIMIT},
        durable::MINIMUM_RETAINED_BYTES,
        files::{DISK_SNAPSHOT, INSTALL_MARKER, STREAM_BUFFER},
    },
    durable::{lock, pack, segment_name, segments, unpack},
    engine::{Delta, Header},
    files,
    medium::{Answered, Emit, Medium, Retained, Retention},
    snapshot::{self, Metadata},
    spill::{self, Stats},
};

/// The disk store of one directory.
#[derive(Debug)]
pub struct DiskStore {
    directory: PathBuf,
    _lock: File,
    metadata: Metadata,
    retention: Retention,
    oldest_cursor: u64,
    segments: u64,
    bytes: u64,
    uncertain: bool,
}

impl DiskStore {
    /// Opens the store of `directory`, bootstrapping it from the snapshot
    /// file `initial` when it lacks a snapshot, and replays its journal.
    pub fn open(
        directory: &Path,
        initial: Option<&Path>,
        retention: Retention,
    ) -> Result<Self> {
        if retention.segments == 0
            || retention.bytes < MINIMUM_RETAINED_BYTES
            || retention.bytes > DELTA_LIMIT.to_u64()
        {
            bail!(InvalidInput, "disk retention {retention:?}")
        }
        let lock = lock(directory)?;
        let path = directory.join(DISK_SNAPSHOT);
        if !path.exists() {
            let Some(initial) = initial else {
                bail!(NotFound, "{} lacks a snapshot", directory.display())
            };
            let pending = files::pending(directory, "bootstrap");
            let mut source = File::open(initial)?;
            let mut target = File::create_new(&pending)?;
            io::copy(&mut source, &mut target)?;
            target.sync_all()?;
            drop(target);
            snapshot::scan(&pending)?;
            fs::rename(&pending, &path)?;
            files::sync_directory(directory)?;
        }
        let mut store = Self {
            directory: directory.to_path_buf(),
            _lock: lock,
            metadata: snapshot::scan(&path)?,
            retention,
            oldest_cursor: 0,
            segments: 0,
            bytes: 0,
            uncertain: false,
        };
        store.finish_install()?;
        for (sequence, path, _) in segments(directory)? {
            let delta = store.read_segment(&path)?;
            if delta.header.sequence != sequence {
                bail!(InvalidData, "{} holds {sequence}", path.display())
            }
            if sequence > store.metadata.header.sequence {
                store.merge(&delta)?;
            }
        }
        store.prune()?;
        Ok(store)
    }

    /// Answers the committed snapshot file.
    #[inline]
    pub fn snapshot_path(&self) -> PathBuf {
        self.directory.join(DISK_SNAPSHOT)
    }

    /// Answers the directory of this store.
    #[inline]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Answers the committed header and row counts.
    #[inline]
    pub const fn metadata(&self) -> Metadata {
        self.metadata
    }

    /// Answers the journal this store retains.
    #[inline]
    pub const fn retained(&self) -> Retained {
        Retained {
            segments: self.segments,
            bytes: self.bytes,
            base: self.metadata.header.sequence,
        }
    }

    /// Answers an error once a commit left the store uncertain; reopening it
    /// recovers the acknowledged state.
    fn settled(&self) -> Result<()> {
        if self.uncertain {
            bail!(
                Other,
                "reopen {} after its uncertain commit",
                self.directory.display(),
            )
        }
        Ok(())
    }

    /// Reads one segment within the disk limits.
    fn read_segment(&self, path: &Path) -> Result<Delta> {
        let delta = unpack(path, DELTA_LIMIT.to_u64())?;
        if delta.changes.len() > CHANGE_LIMIT {
            bail!(
                QuotaExceeded,
                "{} holds over {CHANGE_LIMIT} changes",
                path.display()
            )
        }
        Ok(delta)
    }

    /// Merges one delta into the snapshot.
    fn merge(&mut self, delta: &Delta) -> Result<()> {
        let pending = files::pending(&self.directory, "merged");
        let merged = snapshot::merge(
            &self.snapshot_path(),
            delta,
            &pending,
            CHANGE_LIMIT,
        )?;
        fs::rename(&pending, self.snapshot_path())?;
        files::sync_directory(&self.directory)?;
        self.metadata = merged.metadata;
        Ok(())
    }

    /// Commits one delta; answers `false` for an exact replay of the last
    /// one.
    pub fn commit(&mut self, delta: &Delta) -> Result<bool> {
        self.settled()?;
        let header = self.metadata.header;
        if delta.header.sequence == header.sequence {
            let path = self.directory.join(segment_name(header.sequence));
            if path.exists() && self.read_segment(&path)? == *delta {
                return Ok(false);
            }
            bail!(InvalidData, "a changed replay of {}", header.sequence)
        }
        if !header.leads_to(&delta.header) {
            bail!(InvalidData, "delta {:?} after {header:?}", delta.header)
        }
        if delta.changes.len() > CHANGE_LIMIT {
            bail!(
                QuotaExceeded,
                "{} changes over {CHANGE_LIMIT}",
                delta.changes.len()
            )
        }
        let bytes = pack(delta);
        if bytes.len().to_u64() > self.retention.bytes {
            bail!(
                QuotaExceeded,
                "a segment of {} bytes over the journal budget",
                bytes.len()
            )
        }
        let path = self.directory.join(segment_name(delta.header.sequence));
        let committed = files::publish(&path, |out| Ok(out.write_all(&bytes)?))
            .and_then(|()| self.merge(delta))
            .and_then(|()| self.prune());
        if committed.is_err() {
            self.uncertain = true;
        }
        committed.map(|()| true)
    }

    /// Removes the oldest segments past the retention and answers the
    /// oldest cursor the remaining journal replays from.
    fn prune(&mut self) -> Result<()> {
        let held = segments(&self.directory)?;
        let mut count = held.len().to_u64();
        let mut bytes = held.iter().map(|segment| segment.2).sum::<u64>();
        let sequence = self.metadata.header.sequence;
        let mut kept = Vec::new();
        for (number, path, length) in held {
            let over = count > self.retention.segments.to_u64()
                || bytes > self.retention.bytes;
            if over && number < sequence {
                fs::remove_file(&path)?;
                count = count.saturating_sub(1);
                bytes = bytes.saturating_sub(length);
            } else {
                kept.push(number);
            }
        }
        let mut cursor = sequence;
        for number in kept.into_iter().rev() {
            if number != cursor {
                bail!(InvalidData, "a journal gap at {cursor}")
            }
            cursor = cursor.saturating_sub(1);
        }
        self.segments = count;
        self.bytes = bytes;
        self.oldest_cursor = cursor;
        files::sync_directory(&self.directory)
    }

    /// Hands every delta after `cursor` to `emit`, read from the journal.
    pub fn visit(
        &self,
        cursor: u64,
        emit: &mut dyn FnMut(&Delta) -> Result<()>,
    ) -> Result<()> {
        self.settled()?;
        let sequence = self.metadata.header.sequence;
        if cursor < self.oldest_cursor || cursor > sequence {
            bail!(
                InvalidInput,
                "cursor {cursor} outside {}..={sequence}",
                self.oldest_cursor,
            )
        }
        for next in cursor.saturating_add(1)..=sequence {
            let path = self.directory.join(segment_name(next));
            let delta = self.read_segment(&path)?;
            if delta.header.sequence != next {
                bail!(InvalidData, "{} holds {next}", path.display())
            }
            emit(&delta)?;
        }
        Ok(())
    }

    /// Installs the snapshot file at `pending`, which moves the store
    /// forward.
    pub fn install(&mut self, pending: &Path) -> Result<()> {
        self.settled()?;
        let metadata = snapshot::scan(pending)?;
        if metadata.header.sequence < self.metadata.header.sequence {
            bail!(
                InvalidInput,
                "snapshot {} under committed {}",
                metadata.header.sequence,
                self.metadata.header.sequence,
            )
        }
        let installed = self.mark(metadata.header.sequence).and_then(|()| {
            fs::rename(pending, self.snapshot_path())?;
            files::sync_directory(&self.directory)?;
            self.metadata = metadata;
            self.finish_install()?;
            self.prune()
        });
        if installed.is_err() {
            self.uncertain = true;
        }
        installed
    }

    /// Publishes the install marker of `sequence`.
    fn mark(&self, sequence: u64) -> Result<()> {
        let pending = files::pending(&self.directory, INSTALL_MARKER);
        let mut file = File::create_new(&pending)?;
        file.write_all(&sequence.to_le_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&pending, self.directory.join(INSTALL_MARKER))?;
        files::sync_directory(&self.directory)
    }

    /// Finishes an install the marker names: once the snapshot reached the
    /// marked sequence, the segments up to it leave with the marker.
    fn finish_install(&self) -> Result<()> {
        let marker = self.directory.join(INSTALL_MARKER);
        if !marker.exists() {
            return Ok(());
        }
        let bytes = files::read_limited(&marker, 8)?;
        let Ok(sequence) = <[u8; 8]>::try_from(bytes.as_slice()) else {
            bail!(
                InvalidData,
                "{} holds {} bytes",
                marker.display(),
                bytes.len()
            )
        };
        let sequence = u64::from_le_bytes(sequence);
        if self.metadata.header.sequence >= sequence {
            for (number, path, _) in segments(&self.directory)? {
                if number <= sequence {
                    fs::remove_file(path)?;
                }
            }
        }
        fs::remove_file(marker)?;
        files::sync_directory(&self.directory)
    }

    /// Runs the disk-partitioned join over the snapshot under `budget`
    /// operator bytes, in batches of `batch` rows.
    ///
    /// The scratch partitions of a completed join leave with it; a failed
    /// join keeps them for inspection.
    pub fn query(
        &self,
        budget: usize,
        batch: usize,
        emit: Emit<'_>,
    ) -> Result<Stats> {
        self.settled()?;
        let scratch = files::pending(&self.directory, "query");
        let stats =
            spill::join(&self.snapshot_path(), &scratch, budget, batch, emit)?;
        fs::remove_dir_all(scratch)?;
        Ok(stats)
    }
}

/// A streamed snapshot landing in a pending file of a disk store.
#[derive(Debug)]
pub struct Landing {
    path: PathBuf,
    file: BufWriter<File>,
    declared: u64,
    written: u64,
}

impl Write for Landing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.file.write(bytes)?;
        self.written = self
            .written
            .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
        if self.written > self.declared {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the snapshot passes its declared length",
            ));
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Medium for DiskStore {
    type Landing = Landing;

    #[inline]
    fn header(&self) -> Header {
        self.metadata.header
    }

    #[inline]
    fn oldest_cursor(&self) -> u64 {
        self.oldest_cursor
    }

    #[inline]
    fn retained(&self) -> Retained {
        Self::retained(self)
    }

    #[inline]
    fn healthy(&self) -> Result<()> {
        self.settled()
    }

    #[inline]
    fn commit(&mut self, delta: &Delta) -> Result<bool> {
        Self::commit(self, delta)
    }

    #[inline]
    fn visit(
        &self,
        cursor: u64,
        emit: &mut dyn FnMut(&Delta) -> Result<()>,
    ) -> Result<()> {
        Self::visit(self, cursor, emit)
    }

    fn snapshot(&self) -> Result<(u64, Box<dyn Read + '_>)> {
        let file = File::open(self.snapshot_path())?;
        Ok((file.metadata()?.len(), Box::new(file)))
    }

    fn land(&mut self, bytes: u64) -> Result<Landing> {
        let path = files::pending(&self.directory, "receive");
        let file = File::create_new(&path)?;
        Ok(Landing {
            path,
            file: BufWriter::with_capacity(STREAM_BUFFER, file),
            declared: bytes,
            written: 0,
        })
    }

    fn install(&mut self, landing: Landing, sequence: u64) -> Result<()> {
        let Landing {
            path,
            file,
            declared,
            written,
        } = landing;
        if written != declared {
            bail!(UnexpectedEof, "{written} of {declared} snapshot bytes")
        }
        let file = file.into_inner().map_err(io::IntoInnerError::into_error)?;
        file.sync_all()?;
        drop(file);
        let metadata = snapshot::scan(&path)?;
        if metadata.header.sequence != sequence {
            bail!(
                InvalidData,
                "snapshot {} announced as {sequence}",
                metadata.header.sequence,
            )
        }
        Self::install(self, &path)
    }

    fn query(
        &self,
        batch: usize,
        budget: usize,
        emit: Emit<'_>,
    ) -> Result<Answered> {
        let stats = Self::query(self, budget, batch, emit)?;
        Ok(Answered {
            rows: stats.result_rows,
            buffer_bound: stats.buffer_bound,
        })
    }
}
