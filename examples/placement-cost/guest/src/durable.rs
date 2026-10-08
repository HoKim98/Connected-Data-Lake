//! Linux single-writer durable delta store. All acknowledgements follow fsync.
//! Pending files from interrupted commits remain available for diagnosis.
use crate::engine::{self, Delta, Store};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}
static NEXT: AtomicU64 = AtomicU64::new(0);
const LIMIT: u64 = 512 * 1024 * 1024;
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb88320u32.wrapping_mul(crc & 1));
        }
    }
    !crc
}
pub(crate) fn packed(d: &Delta) -> Vec<u8> {
    let payload = engine::encode(d);
    let mut b = Vec::with_capacity(payload.len() + 16);
    b.extend_from_slice(b"PCJ1");
    b.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    b.extend_from_slice(&crc32(&payload).to_le_bytes());
    b.extend_from_slice(&payload);
    b
}
pub(crate) fn read(path: &Path) -> io::Result<Delta> {
    let f = File::open(path)?;
    let size = f.metadata()?.len();
    if size > LIMIT {
        return Err(invalid("journal segment exceeds limit"));
    }
    let mut b = Vec::new();
    f.take(LIMIT + 1).read_to_end(&mut b)?;
    if b.len() < 16
        || &b[..4] != b"PCJ1"
        || u64::from_le_bytes(b[4..12].try_into().unwrap())
            != b.len() as u64 - 16
    {
        return Err(invalid("incomplete journal segment"));
    }
    if u32::from_le_bytes(b[12..16].try_into().unwrap()) != crc32(&b[16..]) {
        return Err(invalid("journal checksum mismatch"));
    }
    engine::decode(&b[16..]).map_err(invalid)
}
#[derive(Copy, Clone)]
pub struct Retention {
    pub segments: usize,
    pub bytes: u64,
}
impl Default for Retention {
    fn default() -> Self {
        Self {
            segments: 64,
            bytes: 64 * 1024 * 1024,
        }
    }
}
pub struct DurableReplica {
    directory: PathBuf,
    _lock: File,
    pub state: Store,
    pub retained_pending: Vec<PathBuf>,
    needs_recovery: bool,
    pub base_sequence: u64,
    pub oldest_cursor: u64,
    retention: Retention,
    journal_segments: usize,
    journal_bytes: u64,
}
impl DurableReplica {
    pub fn open(directory: &Path, initial: Option<&Store>) -> io::Result<Self> {
        Self::open_with_retention(directory, initial, Retention::default())
    }

    pub fn open_with_retention(
        directory: &Path,
        initial: Option<&Store>,
        retention: Retention,
    ) -> io::Result<Self> {
        if retention.segments == 0 || retention.bytes < 52 {
            return Err(invalid("invalid retention limits"));
        }
        fs::create_dir_all(directory)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join("writer.lock"))?;
        // Kernel ownership survives pathname reuse and releases on process
        // death.
        if unsafe { flock(lock.as_raw_fd(), 2 | 4) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut this = Self {
            directory: directory.to_path_buf(),
            _lock: lock,
            state: Store::new(),
            retained_pending: Vec::new(),
            needs_recovery: false,
            base_sequence: 0,
            oldest_cursor: 0,
            retention,
            journal_segments: 0,
            journal_bytes: 0,
        };
        let snapshot = directory.join("snapshot.bin");
        if !snapshot.exists() {
            let initial =
                initial.ok_or_else(|| invalid("initial snapshot required"))?;
            this.publish("snapshot.bin", &initial.snapshot())?;
        }
        this.state =
            Store::from_snapshot(&read(&snapshot)?).map_err(invalid)?;
        this.base_sequence = this.state.sequence;
        let mut segments = Vec::new();
        for e in fs::read_dir(directory)? {
            let e = e?;
            let name = e.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".pending") {
                this.retained_pending.push(e.path());
            } else if let Some(number) = name.strip_suffix(".delta") {
                let sequence = number
                    .parse::<u64>()
                    .map_err(|_| invalid("invalid segment name"))?;
                segments.push((sequence, e.path()));
            }
        }
        segments.sort_by_key(|x| x.0);
        for (sequence, path) in segments {
            if sequence < this.base_sequence {
                continue;
            }
            let delta = read(&path)?;
            if delta.sequence != sequence {
                return Err(invalid("journal filename/message mismatch"));
            }
            if sequence == this.base_sequence {
                this.state.restore_last(delta).map_err(invalid)?;
            } else {
                this.state.apply(&delta).map_err(invalid)?;
            }
            this.journal_segments += 1;
            this.journal_bytes += path.metadata()?.len();
        }
        this.enforce_retention()?;
        Ok(this)
    }

    fn publish(&self, name: &str, delta: &Delta) -> io::Result<()> {
        let destination = self.directory.join(name);
        if destination.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "committed segment already exists",
            ));
        }
        let bytes = packed(delta);
        if bytes.len() as u64 > LIMIT {
            return Err(invalid("journal segment exceeds limit"));
        }
        let (pending, mut f) = loop {
            let p = self.directory.join(format!(
                "{}-{}-{}.pending",
                name,
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match OpenOptions::new().write(true).create_new(true).open(&p) {
                Ok(f) => break (p, f),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        };
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        // hard_link publishes atomically without replacing an existing commit.
        fs::hard_link(&pending, &destination)?;
        File::open(&self.directory)?.sync_all()?;
        fs::remove_file(&pending)?;
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }

    pub fn ensure_healthy(&self) -> io::Result<()> {
        if self.needs_recovery {
            Err(invalid("reopen durable store after failed commit"))
        } else {
            Ok(())
        }
    }

    pub fn deltas_after(&self, cursor: u64) -> io::Result<Vec<Delta>> {
        let mut out = Vec::new();
        self.visit_deltas_after(cursor, |delta| {
            out.push(delta);
            Ok(())
        })?;
        Ok(out)
    }

    pub fn visit_deltas_after(
        &self,
        cursor: u64,
        mut visit: impl FnMut(Delta) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.needs_recovery {
            return Err(invalid("reopen durable store after failed commit"));
        }
        if cursor > self.state.sequence {
            return Err(invalid("replica cursor ahead of source"));
        }
        if cursor < self.oldest_cursor {
            return Err(invalid("cursor expired: snapshot required"));
        }
        let mut sequence = cursor;
        while sequence < self.state.sequence {
            sequence = sequence
                .checked_add(1)
                .ok_or_else(|| invalid("sequence overflow"))?;
            let delta =
                read(&self.directory.join(format!("{sequence:020}.delta")))?;
            if delta.sequence != sequence {
                return Err(invalid("journal sequence mismatch"));
            }
            visit(delta)?;
        }
        Ok(())
    }

    pub fn commit(&mut self, delta: &Delta) -> io::Result<bool> {
        if self.needs_recovery {
            return Err(invalid("reopen durable store after failed commit"));
        }
        // Validate transaction metadata in the engine before
        // persisting.
        if !self.state.validate(delta).map_err(invalid)? {
            return Ok(false);
        }
        if packed(delta).len() as u64 > self.retention.bytes {
            return Err(invalid(
                "transaction exceeds retained journal byte budget",
            ));
        }
        if let Err(error) =
            self.publish(&format!("{:020}.delta", delta.sequence), delta)
        {
            self.needs_recovery = true;
            return Err(error);
        }
        self.state.apply(delta).map_err(invalid)?;
        self.journal_segments += 1;
        self.journal_bytes += packed(delta).len() as u64;
        if let Err(e) = self.enforce_retention() {
            self.needs_recovery = true;
            return Err(e);
        }
        Ok(true)
    }

    pub fn retained_journal(&self) -> (usize, u64) {
        (self.journal_segments, self.journal_bytes)
    }

    fn replace_snapshot(&self, snapshot: &Delta) -> io::Result<()> {
        let name = format!(
            "snapshot-{}-{}.pending",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = self.directory.join(name);
        let bytes = packed(snapshot);
        if bytes.len() as u64 > LIMIT {
            return Err(invalid("snapshot exceeds limit"));
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(path, self.directory.join("snapshot.bin"))?;
        File::open(&self.directory)?.sync_all()
    }

    fn prune(&mut self) -> io::Result<()> {
        self.journal_segments = 0;
        self.journal_bytes = 0;
        self.oldest_cursor = self.base_sequence;
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(n) = name.strip_suffix(".delta") {
                let sequence: u64 = n.parse().map_err(invalid)?;
                // Keep the latest commit for exact replay after a restart.
                if sequence < self.base_sequence {
                    fs::remove_file(entry.path())?;
                } else {
                    self.journal_segments += 1;
                    self.journal_bytes += entry.metadata()?.len();
                    self.oldest_cursor =
                        self.oldest_cursor.min(sequence.saturating_sub(1));
                }
            }
        }
        File::open(&self.directory)?.sync_all()
    }

    fn enforce_retention(&mut self) -> io::Result<()> {
        if self.journal_segments > self.retention.segments
            || self.journal_bytes > self.retention.bytes
        {
            self.replace_snapshot(&self.state.snapshot())?;
            self.base_sequence = self.state.sequence;
        }
        // Also finish pruning after a crash between snapshot publication and
        // unlink.
        self.prune()
    }

    pub fn install_snapshot(&mut self, snapshot: &Delta) -> io::Result<()> {
        self.ensure_healthy()?;
        if snapshot.sequence < self.state.sequence {
            return Err(invalid("snapshot would move replica backwards"));
        }
        let state = Store::from_snapshot(snapshot).map_err(invalid)?;
        if let Err(e) = self.replace_snapshot(snapshot) {
            self.needs_recovery = true;
            return Err(e);
        }
        self.state = state;
        self.base_sequence = self.state.sequence;
        if let Err(e) = self.prune() {
            self.needs_recovery = true;
            return Err(e);
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Change, Row};
    fn temp() -> PathBuf {
        let p = PathBuf::from(wasm_direct_example_base::temporary_root()).join(
            format!(
                "durable-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ),
        );
        fs::create_dir_all(&p).unwrap();
        p
    }
    fn delta(sequence: u64) -> Delta {
        Delta {
            sequence,
            pipeline: 0,
            minimum: i64::MIN,
            changes: vec![Change::Upsert {
                right: false,
                row: Row {
                    id: sequence,
                    key: Some(7),
                    value: sequence as i64,
                },
            }],
        }
    }
    #[test]
    fn restart_replays_and_last_duplicate_is_noop() {
        let p = temp();
        {
            let mut r = DurableReplica::open(&p, Some(&Store::new())).unwrap();
            r.commit(&delta(1)).unwrap();
            r.commit(&delta(2)).unwrap();
            assert_eq!(r.commit(&delta(2)).unwrap(), false);
        }
        let mut r = DurableReplica::open(&p, None).unwrap();
        assert_eq!(r.state.left.rows.len(), 2);
        assert_eq!(r.commit(&delta(2)).unwrap(), false);
        r.commit(&delta(3)).unwrap();
        assert_eq!(r.state.sequence, 3);
    }
    #[test]
    fn second_writer_is_rejected() {
        let p = temp();
        let _a = DurableReplica::open(&p, Some(&Store::new())).unwrap();
        assert!(DurableReplica::open(&p, None).is_err());
    }
    #[test]
    fn interrupted_unpublished_bytes_are_preserved() {
        let p = temp();
        drop(DurableReplica::open(&p, Some(&Store::new())).unwrap());
        fs::write(p.join("failed.pending"), b"incomplete").unwrap();
        let r = DurableReplica::open(&p, None).unwrap();
        assert_eq!(r.state.sequence, 0);
        assert_eq!(r.retained_pending.len(), 1);
        assert_eq!(fs::read(p.join("failed.pending")).unwrap(), b"incomplete");
    }
    #[test]
    fn corrupted_committed_bytes_are_rejected_not_discarded() {
        let p = temp();
        {
            let mut r = DurableReplica::open(&p, Some(&Store::new())).unwrap();
            r.commit(&delta(1)).unwrap();
        }
        let path = p.join("00000000000000000001.delta");
        let mut bytes = fs::read(&path).unwrap();
        let i = bytes.len() - 1;
        bytes[i] ^= 1;
        fs::write(&path, &bytes).unwrap();
        assert!(DurableReplica::open(&p, None).is_err());
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    #[test]
    fn committed_disk_before_memory_is_recovered() {
        let p = temp();
        {
            let r = DurableReplica::open(&p, Some(&Store::new())).unwrap();
            r.publish("00000000000000000001.delta", &delta(1)).unwrap();
            assert_eq!(r.state.sequence, 0);
        }
        let r = DurableReplica::open(&p, None).unwrap();
        assert_eq!(r.state.sequence, 1);
    }
    #[test]
    fn gap_writes_nothing() {
        let p = temp();
        let mut r = DurableReplica::open(&p, Some(&Store::new())).unwrap();
        assert!(r.commit(&delta(2)).is_err());
        assert_eq!(r.state.sequence, 0);
        assert!(!p.join("00000000000000000002.delta").exists());
    }
    #[test]
    fn failed_publish_requires_reopen() {
        let p = temp();
        let mut r = DurableReplica::open(&p, Some(&Store::new())).unwrap();
        r.publish("00000000000000000001.delta", &delta(1)).unwrap();
        assert!(r.commit(&delta(1)).is_err());
        assert!(r.ensure_healthy().is_err());
        assert!(r.commit(&delta(2)).is_err());
        drop(r);
        let mut r = DurableReplica::open(&p, None).unwrap();
        assert_eq!(r.state.sequence, 1);
        r.commit(&delta(2)).unwrap();
    }
}

#[cfg(test)]
mod retention_tests {
    use super::*;
    use crate::engine::{Change, Row};
    fn root() -> PathBuf {
        PathBuf::from(wasm_direct_example_base::temporary_root()).join(format!(
            "retention-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }
    fn d(sequence: u64) -> Delta {
        Delta {
            sequence,
            pipeline: 0,
            minimum: i64::MIN,
            changes: vec![Change::Upsert {
                right: false,
                row: Row {
                    id: sequence,
                    key: Some(1),
                    value: 1,
                },
            }],
        }
    }
    #[test]
    fn bounded_retention_reopen_replay_and_expired_cursor() {
        let p = root();
        let limits = Retention {
            segments: 2,
            bytes: 300,
        };
        let mut r = DurableReplica::open_with_retention(
            &p,
            Some(&Store::new()),
            limits,
        )
        .unwrap();
        for i in 1..=19 {
            r.commit(&d(i)).unwrap();
            assert!(r.retained_journal().0 <= 2);
            assert!(r.retained_journal().1 <= 300);
        }
        assert!(
            r.deltas_after(0)
                .unwrap_err()
                .to_string()
                .contains("expired")
        );
        let base = r.base_sequence;
        drop(r);
        let mut r =
            DurableReplica::open_with_retention(&p, None, limits).unwrap();
        assert_eq!(r.state.sequence, 19);
        assert_eq!(r.state.left.rows.len(), 19);
        assert!(!r.commit(&d(19)).unwrap());
        assert_eq!(r.deltas_after(base).unwrap().len(), (19 - base) as usize);
        r.commit(&d(20)).unwrap();
    }
    #[test]
    fn crash_after_snapshot_before_pruning_recovers() {
        let p = root();
        let mut r = DurableReplica::open(&p, Some(&Store::new())).unwrap();
        for i in 1..=5 {
            r.commit(&d(i)).unwrap();
        }
        r.replace_snapshot(&r.state.snapshot()).unwrap();
        drop(r);
        let mut r = DurableReplica::open(&p, None).unwrap();
        assert_eq!(r.base_sequence, 5);
        assert_eq!(r.retained_journal().0, 1);
        assert!(!r.commit(&d(5)).unwrap());
        r.commit(&d(6)).unwrap();
    }
    #[test]
    fn oversized_transaction_has_no_partial_commit() {
        let p = root();
        let mut r = DurableReplica::open_with_retention(
            &p,
            Some(&Store::new()),
            Retention {
                segments: 2,
                bytes: 52,
            },
        )
        .unwrap();
        assert!(r.commit(&d(1)).is_err());
        assert_eq!(r.state.sequence, 0);
        r.ensure_healthy().unwrap();
        assert_eq!(r.retained_journal(), (0, 0));
    }
}
