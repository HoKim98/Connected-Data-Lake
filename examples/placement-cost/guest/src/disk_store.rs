//! Disk-backed committed snapshots. Base relations never enter Store.
//! WAL publication precedes streaming merge; acknowledgements follow snapshot
//! rename and directory fsync. Recovery replays any published WAL tail.
use crate::{
    durable::{self, Retention},
    engine::{self, Delta},
    snapshot_stream, spill,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}
static NEXT: AtomicU64 = AtomicU64::new(0);
pub const MAX_DELTA: usize = 16 * 1024 * 1024;
pub const MAX_CHANGES: usize = 500_000;
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub sequence: u64,
    pub pipeline: u64,
    pub minimum: i64,
    pub rows: u64,
}
pub fn validate(path: &Path) -> io::Result<Metadata> {
    let mut r = BufReader::with_capacity(65536, File::open(path)?);
    let mut h = [0; 36];
    r.read_exact(&mut h)?;
    if &h[..4] != b"PCD1" {
        return Err(invalid("bad snapshot magic"));
    }
    let n = |i| u64::from_le_bytes(h[i..i + 8].try_into().unwrap());
    let m = Metadata {
        sequence: n(4),
        pipeline: n(12),
        minimum: n(20) as i64,
        rows: n(28),
    };
    if m.rows.checked_mul(26).and_then(|v| v.checked_add(36))
        != Some(r.get_ref().metadata()?.len())
    {
        return Err(invalid("snapshot size/count mismatch"));
    }
    let mut previous = None;
    for _ in 0..m.rows {
        let mut b = [0; 26];
        r.read_exact(&mut b)?;
        let id = (b[0], u64::from_le_bytes(b[1..9].try_into().unwrap()));
        if b[0] > 1
            || b[9] > 1
            || (b[9] == 0 && b[10..18].iter().any(|&v| v != 0))
            || previous.is_some_and(|p| p >= id)
        {
            return Err(invalid("snapshot identity/null/order invalid"));
        }
        previous = Some(id);
    }
    let mut b = [0];
    if r.read(&mut b)? != 0 {
        return Err(invalid("snapshot grew during validation"));
    }
    Ok(m)
}
pub struct DiskStore {
    pub directory: PathBuf,
    _lock: File,
    pub meta: Metadata,
    retention: Retention,
    pub oldest_cursor: u64,
    segments: usize,
    bytes: u64,
    unhealthy: bool,
}
impl DiskStore {
    pub fn snapshot(&self) -> PathBuf {
        self.directory.join("snapshot.pcd")
    }

    pub fn temporary(&self, label: &str) -> PathBuf {
        self.directory.join(format!(
            "{label}-{}-{}.pending",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    pub fn open(
        directory: &Path,
        initial: Option<&Path>,
        retention: Retention,
    ) -> io::Result<Self> {
        if retention.segments == 0
            || retention.bytes < 52
            || retention.bytes > MAX_DELTA as u64
        {
            return Err(invalid("invalid disk retention limits"));
        }
        fs::create_dir_all(directory)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join("writer.lock"))?;
        if unsafe { flock(lock.as_raw_fd(), 2 | 4) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut s = Self {
            directory: directory.into(),
            _lock: lock,
            meta: Metadata {
                sequence: 0,
                pipeline: 0,
                minimum: i64::MIN,
                rows: 0,
            },
            retention,
            oldest_cursor: 0,
            segments: 0,
            bytes: 0,
            unhealthy: false,
        };
        if !s.snapshot().exists() {
            let input = initial
                .ok_or_else(|| invalid("initial disk snapshot required"))?;
            let pending = s.temporary("bootstrap");
            let mut src = File::open(input)?;
            let mut dst = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&pending)?;
            io::copy(&mut src, &mut dst)?;
            dst.sync_all()?;
            drop(dst);
            validate(&pending)?;
            fs::rename(&pending, s.snapshot())?;
            File::open(directory)?.sync_all()?;
        }
        s.meta = validate(&s.snapshot())?;
        s.finish_install()?;
        for (sequence, path, _) in s.logs()? {
            let d = s.read_delta(&path)?;
            if sequence != d.sequence {
                return Err(invalid("journal filename/sequence mismatch"));
            }
            if sequence > s.meta.sequence {
                s.merge(&d)?;
            }
        }
        s.prune()?;
        Ok(s)
    }

    fn logs(&self) -> io::Result<Vec<(u64, PathBuf, u64)>> {
        let mut v = Vec::new();
        for e in fs::read_dir(&self.directory)? {
            let e = e?;
            let name = e.file_name();
            let name = name.to_string_lossy();
            if let Some(n) = name.strip_suffix(".delta") {
                v.push((
                    n.parse().map_err(invalid)?,
                    e.path(),
                    e.metadata()?.len(),
                ));
            }
        }
        v.sort_by_key(|x| x.0);
        Ok(v)
    }

    fn read_delta(&self, path: &Path) -> io::Result<Delta> {
        if path.metadata()?.len() > MAX_DELTA as u64 {
            return Err(invalid("disk journal exceeds input cap"));
        }
        let d = durable::read(path)?;
        if d.changes.len() > MAX_CHANGES {
            return Err(invalid("disk journal exceeds change cap"));
        }
        Ok(d)
    }

    pub fn healthy(&self) -> io::Result<()> {
        if self.unhealthy {
            Err(invalid("reopen disk store after uncertain commit"))
        } else {
            Ok(())
        }
    }

    fn merge(&mut self, d: &Delta) -> io::Result<()> {
        let pending = self.temporary("merged");
        let a =
            snapshot_stream::apply(&self.snapshot(), d, &pending, MAX_CHANGES)?;
        fs::rename(&pending, self.snapshot())?;
        File::open(&self.directory)?.sync_all()?;
        self.meta = Metadata {
            sequence: a.sequence,
            pipeline: a.pipeline,
            minimum: d.minimum,
            rows: a.rows,
        };
        Ok(())
    }

    pub fn commit(&mut self, d: &Delta) -> io::Result<bool> {
        self.healthy()?;
        if d.sequence == self.meta.sequence {
            let path = self.directory.join(format!("{:020}.delta", d.sequence));
            if path.exists() && self.read_delta(&path)? == *d {
                return Ok(false);
            }
            return Err(invalid("conflicting or unverifiable replay"));
        }
        if self.meta.sequence.checked_add(1) != Some(d.sequence)
            || d.pipeline < self.meta.pipeline
            || d.pipeline > self.meta.pipeline.saturating_add(1)
            || (d.pipeline == self.meta.pipeline
                && d.minimum != self.meta.minimum)
        {
            return Err(invalid("invalid sequence or pipeline transition"));
        }
        if d.changes.len() > MAX_CHANGES {
            return Err(invalid("transaction exceeds change cap"));
        }
        let bytes = durable::packed(d);
        if bytes.len() as u64 > self.retention.bytes {
            return Err(invalid("transaction exceeds journal byte budget"));
        }
        let result = (|| {
            let pending = self.temporary("wal");
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&pending)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            fs::hard_link(
                &pending,
                self.directory.join(format!("{:020}.delta", d.sequence)),
            )?;
            File::open(&self.directory)?.sync_all()?;
            fs::remove_file(pending)?;
            self.merge(d)?;
            self.prune()
        })();
        if let Err(e) = result {
            self.unhealthy = true;
            return Err(e);
        }
        Ok(true)
    }

    fn prune(&mut self) -> io::Result<()> {
        let logs = self.logs()?;
        self.segments = logs.len();
        self.bytes = logs.iter().map(|x| x.2).sum();
        for (seq, path, size) in &logs {
            if self.segments <= self.retention.segments
                && self.bytes <= self.retention.bytes
            {
                break;
            }
            if *seq >= self.meta.sequence {
                return Err(invalid(
                    "cannot prune unmerged or last transaction",
                ));
            }
            fs::remove_file(path)?;
            self.segments -= 1;
            self.bytes -= size;
        }
        let logs = self.logs()?;
        let mut expected = self.meta.sequence;
        for (seq, _, _) in logs.iter().rev() {
            if *seq != expected {
                return Err(invalid("retained journal gap"));
            }
            expected = expected.saturating_sub(1);
        }
        self.oldest_cursor = expected;
        File::open(&self.directory)?.sync_all()
    }

    pub fn retained(&self) -> (usize, u64) {
        (self.segments, self.bytes)
    }

    pub fn visit(
        &self,
        cursor: u64,
        mut emit: impl FnMut(Delta) -> io::Result<()>,
    ) -> io::Result<()> {
        self.healthy()?;
        if cursor < self.oldest_cursor || cursor > self.meta.sequence {
            return Err(invalid("cursor expired or ahead"));
        }
        let mut n = cursor;
        while n < self.meta.sequence {
            n += 1;
            let d = self
                .read_delta(&self.directory.join(format!("{n:020}.delta")))?;
            if d.sequence != n {
                return Err(invalid("journal cursor mismatch"));
            }
            emit(d)?;
        }
        Ok(())
    }

    pub fn install(&mut self, pending: &Path) -> io::Result<()> {
        self.healthy()?;
        let meta = validate(pending)?;
        if meta.sequence < self.meta.sequence {
            return Err(invalid("snapshot would move disk replica backwards"));
        }
        // Snapshot replacement marks a new journal epoch. Publish the clearing
        // marker first; recovery can safely drop old deltas only after checking
        // the snapshot reached the marker sequence.
        let marker = self.directory.join("install-sequence");
        let result = (|| {
            let tmp = self.temporary("install-marker");
            let mut f =
                OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(&meta.sequence.to_le_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(tmp, &marker)?;
            File::open(&self.directory)?.sync_all()?;
            fs::rename(pending, self.snapshot())?;
            File::open(&self.directory)?.sync_all()?;
            self.meta = meta;
            self.finish_install()?;
            self.prune()
        })();
        if let Err(e) = result {
            self.unhealthy = true;
            return Err(e);
        }
        Ok(())
    }

    fn finish_install(&self) -> io::Result<()> {
        let marker = self.directory.join("install-sequence");
        if marker.exists() {
            let b = fs::read(&marker)?;
            let seq =
                u64::from_le_bytes(b.as_slice().try_into().map_err(invalid)?);
            if self.meta.sequence >= seq {
                for (n, p, _) in self.logs()? {
                    if n <= seq {
                        fs::remove_file(p)?;
                    }
                }
            }
            fs::remove_file(marker)?;
            File::open(&self.directory)?.sync_all()?;
        }
        Ok(())
    }

    pub fn query(
        &self,
        budget: usize,
        batch: usize,
        emit: impl FnMut(&[engine::Joined]) -> io::Result<()>,
    ) -> io::Result<spill::Stats> {
        self.healthy()?;
        let root = self.temporary("query");
        let s =
            spill::snapshot_join(&self.snapshot(), &root, budget, batch, emit)?;
        // Completed scratch partitions are disposable; failure scratch remains.
        fs::remove_dir_all(root)?;
        Ok(s)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Change, Row, Store};
    fn root() -> PathBuf {
        let p = wasm_direct_example_base::temporary_root().join(format!(
            "disk-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        p
    }
    fn d(n: u64) -> Delta {
        Delta {
            sequence: n,
            pipeline: n,
            minimum: n as i64,
            changes: vec![Change::Upsert {
                right: false,
                row: Row {
                    id: n,
                    key: Some(n % 3),
                    value: n as i64,
                },
            }],
        }
    }
    fn init(root: &Path) -> PathBuf {
        let p = root.join("initial.pcd");
        fs::write(&p, engine::encode(&Store::new().snapshot())).unwrap();
        p
    }
    fn limits() -> Retention {
        Retention {
            segments: 2,
            bytes: 300,
        }
    }
    #[test]
    fn disk_replay_retention_and_exact_streamed_state() {
        let p = root();
        let input = init(&p);
        let mut r =
            DiskStore::open(&p.join("store"), Some(&input), limits()).unwrap();
        assert!(DiskStore::open(&p.join("store"), None, limits()).is_err());
        let mut expected = Store::new();
        for n in 1..=9 {
            r.commit(&d(n)).unwrap();
            expected.apply(&d(n)).unwrap();
            assert_eq!(
                fs::read(r.snapshot()).unwrap(),
                engine::encode(&expected.snapshot())
            );
            assert!(r.retained().0 <= 2);
            assert!(r.retained().1 <= 300);
        }
        assert!(!r.commit(&d(9)).unwrap());
        assert!(r.visit(0, |_| Ok(())).is_err());
        drop(r);
        let mut r = DiskStore::open(&p.join("store"), None, limits()).unwrap();
        assert!(!r.commit(&d(9)).unwrap());
        r.commit(&d(10)).unwrap();
    }
    #[test]
    fn disk_published_wal_recovers_and_pending_survives() {
        let p = root();
        let input = init(&p);
        let r =
            DiskStore::open(&p.join("store"), Some(&input), limits()).unwrap();
        fs::write(
            r.directory.join("00000000000000000001.delta"),
            durable::packed(&d(1)),
        )
        .unwrap();
        fs::write(r.directory.join("interrupted.pending"), b"partial").unwrap();
        drop(r);
        let r = DiskStore::open(&p.join("store"), None, limits()).unwrap();
        assert_eq!(r.meta.sequence, 1);
        assert_eq!(
            fs::read(r.directory.join("interrupted.pending")).unwrap(),
            b"partial"
        );
    }
    #[test]
    fn disk_rejects_gap_corruption_and_uncertain_publish() {
        let p = root();
        let input = init(&p);
        let mut r =
            DiskStore::open(&p.join("store"), Some(&input), limits()).unwrap();
        assert!(r.commit(&d(2)).is_err());
        assert!(r.healthy().is_ok());
        let path = r.directory.join("00000000000000000001.delta");
        fs::write(&path, durable::packed(&d(1))).unwrap();
        assert!(r.commit(&d(1)).is_err());
        assert!(r.healthy().is_err());
        drop(r);
        let mut b = fs::read(&path).unwrap();
        b[20] ^= 1;
        fs::write(&path, &b).unwrap();
        assert!(DiskStore::open(&p.join("store"), None, limits()).is_err());
        assert_eq!(fs::read(path).unwrap(), b);
    }
    #[test]
    fn disk_install_interruption_before_and_after_publication() {
        for published in [false, true] {
            let p = root();
            let input = init(&p);
            let mut r =
                DiskStore::open(&p.join("store"), Some(&input), limits())
                    .unwrap();
            r.commit(&d(1)).unwrap();
            fs::write(r.directory.join("install-sequence"), 2u64.to_le_bytes())
                .unwrap();
            if published {
                let mut state = Store::new();
                state.apply(&d(1)).unwrap();
                state.apply(&d(2)).unwrap();
                fs::write(r.snapshot(), engine::encode(&state.snapshot()))
                    .unwrap();
            }
            drop(r);
            let mut r =
                DiskStore::open(&p.join("store"), None, limits()).unwrap();
            assert_eq!(r.meta.sequence, if published { 2 } else { 1 });
            assert_eq!(r.retained().0, if published { 0 } else { 1 });
            r.commit(&d(if published { 3 } else { 2 })).unwrap();
        }
    }
    #[test]
    fn disk_malformed_install_keeps_committed_snapshot() {
        let p = root();
        let input = init(&p);
        let mut r =
            DiskStore::open(&p.join("store"), Some(&input), limits()).unwrap();
        let pending = r.temporary("bad");
        fs::write(&pending, b"truncated").unwrap();
        assert!(r.install(&pending).is_err());
        assert!(r.healthy().is_ok());
        assert_eq!(r.meta.sequence, 0);
        assert_eq!(fs::read(r.snapshot()).unwrap(), fs::read(input).unwrap());
        assert!(pending.exists());
    }
}
