//! A single-writer durable replica: the relations in memory over a synced
//! journal of delta segments and a synced snapshot.
//!
//! Every acknowledgement follows the fsync of what it acknowledges. A commit
//! admits the delta against the engine first, publishes its segment
//! `<sequence>.delta` exclusively ([`crate::files::publish`]) and only then
//! applies it in memory, so a restart replays exactly the acknowledged
//! deltas. Once the journal passes its [`Retention`], the replica publishes
//! a new `snapshot.bin` and prunes the segments it covers, keeping the last
//! one so an exact replay of it keeps the state as it is after a restart.
//!
//! A segment is `PCJ1`, the payload length, the CRC-32 of the payload and the
//! PCD1 payload. A writer holds an exclusive lock on `writer.lock` for its
//! whole life; the kernel releases it when the process ends. Pending files of
//! an interrupted publication stay in place and appear in
//! [`DurableReplica::pending_files`].

use alloc::{boxed::Box, format, string::String, vec::Vec};
use std::{
    fs::{self, File, TryLockError},
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
};

use ::wasm_direct_core::{
    error::bail, primitive::U64Primitive, result::Result,
};

use crate::{
    consts::{
        durable::{
            CRC_TABLE, JOURNAL_HEADER_BYTES, JOURNAL_MAGIC,
            MINIMUM_RETAINED_BYTES, SEGMENT_LIMIT,
        },
        files::{DELTA_SUFFIX, DURABLE_SNAPSHOT, LOCK_FILE, PENDING_SUFFIX},
    },
    engine::{self, Delta, Header, Store},
    files,
    medium::{Answered, Emit, Medium, Retained, Retention},
};

/// Answers the CRC-32 of `bytes`.
fn crc32(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0_u32, |crc, &byte| {
        let index = usize::from(crc.to_le_bytes()[0] ^ byte);
        (crc >> 8) ^ CRC_TABLE[index]
    })
}

/// Answers one delta packed as a journal segment.
pub(crate) fn pack(delta: &Delta) -> Vec<u8> {
    let payload = engine::encode(delta);
    let mut bytes =
        Vec::with_capacity(payload.len().saturating_add(JOURNAL_HEADER_BYTES));
    bytes.extend_from_slice(&JOURNAL_MAGIC);
    bytes.extend_from_slice(&payload.len().to_u64().to_le_bytes());
    bytes.extend_from_slice(&crc32(&payload).to_le_bytes());
    bytes.extend_from_slice(&payload);
    bytes
}

/// Reads one journal segment of at most `limit` bytes.
pub(crate) fn unpack(path: &Path, limit: u64) -> Result<Delta> {
    let bytes = files::read_limited(path, limit)?;
    let Some((header, payload)) =
        bytes.split_first_chunk::<JOURNAL_HEADER_BYTES>()
    else {
        bail!(UnexpectedEof, "{} holds a partial segment", path.display())
    };
    let mut length = [0; 8];
    length.copy_from_slice(&header[4..12]);
    let mut crc = [0; 4];
    crc.copy_from_slice(&header[12..]);
    if header[..4] != JOURNAL_MAGIC
        || u64::from_le_bytes(length) != payload.len().to_u64()
    {
        bail!(InvalidData, "{} holds a partial segment", path.display())
    }
    if u32::from_le_bytes(crc) != crc32(payload) {
        bail!(InvalidData, "{} fails its CRC-32", path.display())
    }
    engine::decode(payload)
}

/// Takes the writer lock of `directory`.
pub(crate) fn lock(directory: &Path) -> Result<File> {
    fs::create_dir_all(directory)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(directory.join(LOCK_FILE))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => {
            bail!(ResourceBusy, "another writer holds {}", directory.display(),)
        }
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

/// Answers the segment name of `sequence`.
pub(crate) fn segment_name(sequence: u64) -> String {
    format!("{sequence:020}{DELTA_SUFFIX}")
}

/// Answers every segment of `directory` as its sequence, path and length,
/// in sequence order.
pub(crate) fn segments(directory: &Path) -> Result<Vec<(u64, PathBuf, u64)>> {
    let mut segments = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if let Some(number) = name.strip_suffix(DELTA_SUFFIX) {
            let sequence = number
                .parse::<u64>()
                .or_else(|_| bail!(InvalidData, "segment name {name:?}"))?;
            segments.push((sequence, entry.path(), entry.metadata()?.len()));
        }
    }
    segments.sort_unstable();
    Ok(segments)
}

/// The durable replica of one directory.
#[derive(Debug)]
pub struct DurableReplica {
    directory: PathBuf,
    _lock: File,
    state: Store,
    pending: Vec<PathBuf>,
    uncertain: bool,
    base: u64,
    oldest_cursor: u64,
    retention: Retention,
    segments: u64,
    bytes: u64,
}

impl DurableReplica {
    /// Opens the replica of `directory`, bootstrapping it from `initial` when
    /// it lacks a snapshot, and replays its journal.
    pub fn open(
        directory: &Path,
        initial: Option<&Store>,
        retention: Retention,
    ) -> Result<Self> {
        if retention.segments == 0 || retention.bytes < MINIMUM_RETAINED_BYTES {
            bail!(InvalidInput, "retention {retention:?}")
        }
        let lock = lock(directory)?;
        let snapshot = directory.join(DURABLE_SNAPSHOT);
        if !snapshot.exists() {
            let Some(initial) = initial else {
                bail!(NotFound, "{} lacks a snapshot", directory.display())
            };
            let bytes = pack(&initial.snapshot());
            files::publish(&snapshot, |out| Ok(out.write_all(&bytes)?))?;
        }
        let mut state =
            Store::from_snapshot(&unpack(&snapshot, SEGMENT_LIMIT)?)?;
        let base = state.header.sequence;
        let mut pending = Vec::new();
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            if path.to_string_lossy().ends_with(PENDING_SUFFIX) {
                pending.push(path);
            }
        }
        let (mut segments_held, mut bytes_held) = (0_u64, 0_u64);
        for (sequence, path, length) in segments(directory)? {
            if sequence < base {
                continue;
            }
            let delta = unpack(&path, SEGMENT_LIMIT)?;
            if delta.header.sequence != sequence {
                bail!(InvalidData, "{} holds {sequence}", path.display())
            }
            if sequence == base {
                state.restore_last(delta)?;
            } else {
                state.apply(&delta)?;
            }
            segments_held = segments_held.saturating_add(1);
            bytes_held = bytes_held.saturating_add(length);
        }
        let mut replica = Self {
            directory: directory.to_path_buf(),
            _lock: lock,
            state,
            pending,
            uncertain: false,
            base,
            oldest_cursor: base,
            retention,
            segments: segments_held,
            bytes: bytes_held,
        };
        replica.enforce_retention()?;
        Ok(replica)
    }

    /// Answers the relations.
    #[inline]
    pub const fn state(&self) -> &Store {
        &self.state
    }

    /// Answers the pending files an interrupted publication left.
    #[inline]
    pub fn pending_files(&self) -> &[PathBuf] {
        &self.pending
    }

    /// Answers an error once a commit left the replica uncertain; reopening
    /// it recovers the acknowledged state.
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

    /// Commits one delta; answers `false` for an exact replay of the last
    /// one.
    pub fn commit(&mut self, delta: &Delta) -> Result<bool> {
        self.settled()?;
        if !self.state.admits(delta)? {
            return Ok(false);
        }
        let bytes = pack(delta);
        let length = bytes.len().to_u64();
        if length > self.retention.bytes {
            bail!(
                QuotaExceeded,
                "a segment of {length} bytes over the journal budget",
            )
        }
        let path = self.directory.join(segment_name(delta.header.sequence));
        if let Err(error) =
            files::publish(&path, |out| Ok(out.write_all(&bytes)?))
        {
            self.uncertain = true;
            return Err(error);
        }
        self.state.apply(delta)?;
        self.segments = self.segments.saturating_add(1);
        self.bytes = self.bytes.saturating_add(length);
        if let Err(error) = self.enforce_retention() {
            self.uncertain = true;
            return Err(error);
        }
        Ok(true)
    }

    /// Hands every delta after `cursor` to `emit`, read from the journal.
    pub fn visit(
        &self,
        cursor: u64,
        emit: &mut dyn FnMut(&Delta) -> Result<()>,
    ) -> Result<()> {
        self.settled()?;
        let sequence = self.state.header.sequence;
        if cursor < self.oldest_cursor || cursor > sequence {
            bail!(
                InvalidInput,
                "cursor {cursor} outside {}..={sequence}",
                self.oldest_cursor,
            )
        }
        for next in cursor.saturating_add(1)..=sequence {
            let path = self.directory.join(segment_name(next));
            let delta = unpack(&path, SEGMENT_LIMIT)?;
            if delta.header.sequence != next {
                bail!(InvalidData, "{} holds {next}", path.display())
            }
            emit(&delta)?;
        }
        Ok(())
    }

    /// Answers the journal this replica retains.
    #[inline]
    pub const fn retained(&self) -> Retained {
        Retained {
            segments: self.segments,
            bytes: self.bytes,
            base: self.base,
        }
    }

    /// Replaces the relations with `snapshot`, which moves the replica
    /// forward.
    pub fn install(&mut self, snapshot: &Delta) -> Result<()> {
        self.settled()?;
        if snapshot.header.sequence < self.state.header.sequence {
            bail!(
                InvalidInput,
                "snapshot {} under committed {}",
                snapshot.header.sequence,
                self.state.header.sequence,
            )
        }
        let state = Store::from_snapshot(snapshot)?;
        let installed = self.replace_snapshot(snapshot).and_then(|()| {
            self.state = state;
            self.base = self.state.header.sequence;
            self.prune()
        });
        if installed.is_err() {
            self.uncertain = true;
        }
        installed
    }

    /// Publishes `snapshot` over the committed one.
    fn replace_snapshot(&self, snapshot: &Delta) -> Result<()> {
        let bytes = pack(snapshot);
        if bytes.len().to_u64() > SEGMENT_LIMIT {
            bail!(FileTooLarge, "a snapshot of {} bytes", bytes.len())
        }
        let pending = files::pending(&self.directory, DURABLE_SNAPSHOT);
        let mut file = File::create_new(&pending)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&pending, self.directory.join(DURABLE_SNAPSHOT))?;
        files::sync_directory(&self.directory)
    }

    /// Removes the segments the snapshot covers, keeping its own last delta.
    fn prune(&mut self) -> Result<()> {
        self.segments = 0;
        self.bytes = 0;
        self.oldest_cursor = self.base;
        for (sequence, path, length) in segments(&self.directory)? {
            if sequence < self.base {
                fs::remove_file(path)?;
            } else {
                self.segments = self.segments.saturating_add(1);
                self.bytes = self.bytes.saturating_add(length);
                self.oldest_cursor =
                    self.oldest_cursor.min(sequence.saturating_sub(1));
            }
        }
        files::sync_directory(&self.directory)
    }

    /// Folds the journal into the snapshot once it passes the retention, and
    /// finishes a fold an interruption left halfway.
    fn enforce_retention(&mut self) -> Result<()> {
        if self.segments > self.retention.segments.to_u64()
            || self.bytes > self.retention.bytes
        {
            self.replace_snapshot(&self.state.snapshot())?;
            self.base = self.state.header.sequence;
        }
        self.prune()
    }
}

impl Medium for DurableReplica {
    type Landing = Vec<u8>;

    #[inline]
    fn header(&self) -> Header {
        self.state.header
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
        let bytes = engine::encode(&self.state.snapshot());
        Ok((bytes.len().to_u64(), Box::new(Cursor::new(bytes))))
    }

    fn land(&mut self, bytes: u64) -> Result<Self::Landing> {
        Ok(Vec::with_capacity(usize::try_from(bytes).unwrap_or(0)))
    }

    fn install(&mut self, landing: Vec<u8>, sequence: u64) -> Result<()> {
        let snapshot = engine::decode(&landing)?;
        if snapshot.header.sequence != sequence {
            bail!(
                InvalidData,
                "snapshot {} announced as {sequence}",
                snapshot.header.sequence,
            )
        }
        Self::install(self, &snapshot)
    }

    fn query(
        &self,
        batch: usize,
        _budget: usize,
        emit: Emit<'_>,
    ) -> Result<Answered> {
        self.settled()?;
        let rows = self.state.join(batch, emit)?;
        Ok(Answered {
            rows,
            buffer_bound: 0,
        })
    }
}
