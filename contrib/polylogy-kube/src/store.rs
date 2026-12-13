//! The object store: a snapshot plus a journal under `<state>/kube`.
//!
//! - `lock` serializes writers (`flock` exclusive) against readers (`flock`
//!   read lock).
//! - `snapshot.json` holds `{"seq": S, "objects": {key: object}}`.
//! - `journal.jsonl` starts with `{"base": S}` and holds one event per line,
//!   `{"seq": N, "type": "ADDED" | "MODIFIED" | "DELETED", "key": K, "object":
//!   O}`. Loading replays every line above the snapshot's `seq`.
//!
//! Every write takes the next sequence number, which is also the object's
//! `metadata.resourceVersion`; a list answers the store's sequence as its
//! own. A compaction folds the journal into the snapshot and keeps the last
//! records for watchers that still read behind it.

use alloc::{
    borrow::ToOwned,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};

use serde_json::{Map, Value, json};
use wasm_direct_core::result::Result;

use crate::{
    io::{self, Lock},
    json,
    settings::Settings,
};

/// The kind of one change.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Added,
    Modified,
    Deleted,
}

impl Change {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "ADDED",
            Self::Modified => "MODIFIED",
            Self::Deleted => "DELETED",
        }
    }
}

/// The storage key of one object.
pub fn key(storage: &str, namespace: &str, name: &str) -> String {
    format!("{storage}/{namespace}/{name}")
}

/// The storage name and namespace a key starts with.
pub fn prefix(storage: &str, namespace: Option<&str>) -> String {
    match namespace {
        Some(namespace) => format!("{storage}/{namespace}/"),
        None => format!("{storage}/"),
    }
}

/// One loaded store, locked until [`Store::commit`] or [`Store::release`].
pub struct Store {
    dir: String,
    lock: Option<Lock>,
    exclusive: bool,
    /// The last sequence number.
    pub seq: u64,
    /// The sequence number the snapshot holds.
    base: u64,
    objects: BTreeMap<String, Value>,
    journal_records: usize,
    journal_bytes: u64,
    pending: Vec<u8>,
    pending_records: usize,
    compact_records: usize,
    compact_bytes: u64,
    keep_records: usize,
}

impl Store {
    /// Loads the store under a read lock (reads) or an exclusive lock
    /// (writes).
    pub async fn open(settings: &Settings, exclusive: bool) -> Result<Self> {
        let dir = if settings.state.is_empty() {
            let mut resolved = settings.clone();
            resolved.resolve_host_defaults().await;
            if resolved.state.is_empty() {
                return Err(wasm_direct_core::error::ErrorKind::NotFound.into());
            }
            resolved.store_dir()
        } else {
            settings.store_dir()
        };
        io::mkdir(&dir).await?;
        let lock = Lock::take(&format!("{dir}/lock"), exclusive).await?;
        let mut store = Self {
            dir,
            lock: Some(lock),
            exclusive,
            seq: 0,
            base: 0,
            objects: BTreeMap::new(),
            journal_records: 0,
            journal_bytes: 0,
            pending: Vec::new(),
            pending_records: 0,
            compact_records: settings.kube.compact_records.max(1),
            compact_bytes: settings.kube.compact_bytes.max(1),
            keep_records: settings.kube.keep_records,
        };
        if let Err(error) = store.load().await {
            store.release().await?;
            return Err(error);
        }
        Ok(store)
    }

    /// Reads the snapshot and replays the journal.
    async fn load(&mut self) -> Result<()> {
        if let Some(bytes) = io::read(&self.snapshot_path()).await? {
            let snapshot: Value = serde_json::from_slice(&bytes)?;
            self.base = json::int_at(&snapshot, &["seq"])
                .and_then(|seq| u64::try_from(seq).ok())
                .unwrap_or(0);
            self.seq = self.base;
            if let Some(Value::Object(objects)) =
                json::at(&snapshot, &["objects"])
            {
                for (key, object) in objects {
                    self.objects.insert(key.clone(), object.clone());
                }
            }
        }
        if let Some(bytes) = io::read(&self.journal_path()).await? {
            self.journal_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            for line in bytes.split(|byte| *byte == b'\n') {
                if line.is_empty() {
                    continue;
                }
                let Ok(record) = serde_json::from_slice::<Value>(line) else {
                    continue;
                };
                let Some(seq) = record.get("seq").and_then(Value::as_u64)
                else {
                    continue;
                };
                self.journal_records += 1;
                if seq <= self.base {
                    continue;
                }
                self.seq = self.seq.max(seq);
                let key = json::text(&record, &["key"]).to_owned();
                match json::text(&record, &["type"]) {
                    "DELETED" => {
                        self.objects.remove(&key);
                    }
                    _ => {
                        if let Some(object) = record.get("object") {
                            self.objects.insert(key, object.clone());
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// The directory of the store.
    pub fn dir(&self) -> &str {
        &self.dir
    }

    fn snapshot_path(&self) -> String {
        format!("{}/snapshot.json", self.dir)
    }

    fn journal_path(&self) -> String {
        format!("{}/journal.jsonl", self.dir)
    }

    /// One object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.objects.get(key)
    }

    /// One object by storage name, namespace and name.
    pub fn find(
        &self,
        storage: &str,
        namespace: &str,
        name: &str,
    ) -> Option<&Value> {
        self.objects.get(&key(storage, namespace, name))
    }

    /// The objects of one storage name, in one namespace or in all.
    pub fn range<'a>(
        &'a self,
        storage: &str,
        namespace: Option<&str>,
    ) -> impl Iterator<Item = (&'a String, &'a Value)> + 'a {
        let start = prefix(storage, namespace);
        self.objects
            .range(start.clone()..)
            .take_while(move |(key, _)| key.starts_with(&start))
    }

    /// The objects of one storage name, cloned.
    pub fn all(&self, storage: &str, namespace: Option<&str>) -> Vec<Value> {
        self.range(storage, namespace)
            .map(|(_, object)| object.clone())
            .collect()
    }

    /// Every key.
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.objects.keys()
    }

    /// Writes one object; answers the stored object, whose
    /// `resourceVersion` is the new sequence number. A write that changes
    /// nothing keeps the stored object and its sequence number.
    pub fn put(&mut self, key: &str, mut object: Value) -> Value {
        let previous = self.objects.get(key);
        if let Some(previous) = previous {
            let version =
                json::text(previous, &["metadata", "resourceVersion"])
                    .to_owned();
            json::object_mut(&mut object, &["metadata"])
                .insert("resourceVersion".to_string(), Value::String(version));
            if *previous == object {
                return object;
            }
        }
        let change = if previous.is_some() {
            Change::Modified
        } else {
            Change::Added
        };
        self.seq += 1;
        json::object_mut(&mut object, &["metadata"]).insert(
            "resourceVersion".to_string(),
            Value::String(self.seq.to_string()),
        );
        self.record(change, key, &object);
        self.objects.insert(key.to_owned(), object.clone());
        object
    }

    /// Removes one object; answers its last state.
    pub fn delete(&mut self, key: &str) -> Option<Value> {
        let mut object = self.objects.remove(key)?;
        self.seq += 1;
        json::object_mut(&mut object, &["metadata"]).insert(
            "resourceVersion".to_string(),
            Value::String(self.seq.to_string()),
        );
        self.record(Change::Deleted, key, &object);
        Some(object)
    }

    fn record(&mut self, change: Change, key: &str, object: &Value) {
        let mut record = Map::new();
        record.insert("seq".to_string(), json!(self.seq));
        record.insert("type".to_string(), json::string(change.as_str()));
        record.insert("key".to_string(), json::string(key));
        record.insert("object".to_string(), object.clone());
        self.pending.extend(json::bytes(&Value::Object(record)));
        self.pending.push(b'\n');
        self.pending_records += 1;
    }

    /// Whether this load writes.
    pub const fn exclusive(&self) -> bool {
        self.exclusive
    }

    /// Appends the pending records, compacts when the journal is long, and
    /// gives the lock back.
    pub async fn commit(mut self) -> Result<()> {
        let result = self.flush().await;
        let released = self.release_lock().await;
        result?;
        released
    }

    async fn flush(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let journal = self.journal_path();
        if io::read_head(&journal, 1)
            .await?
            .is_none_or(|head| head.is_empty())
        {
            let mut header = json::bytes(&json!({ "base": self.base }));
            header.push(b'\n');
            header.append(&mut self.pending);
            self.pending = header;
        }
        self.journal_bytes = io::append(&journal, &self.pending).await?;
        self.journal_records += self.pending_records;
        self.pending.clear();
        self.pending_records = 0;
        if self.journal_records > self.compact_records
            || self.journal_bytes > self.compact_bytes
        {
            self.compact().await?;
        }
        Ok(())
    }

    /// Folds the journal into the snapshot.
    async fn compact(&mut self) -> Result<()> {
        let objects: Map<String, Value> = self
            .objects
            .iter()
            .map(|(key, object)| (key.clone(), object.clone()))
            .collect();
        let snapshot = json!({ "seq": self.seq, "objects": objects });
        io::replace(&self.snapshot_path(), &json::bytes(&snapshot)).await?;
        let journal = self.journal_path();
        let bytes = io::read(&journal).await?.unwrap_or_default();
        let lines: Vec<&[u8]> = bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty() && !line.starts_with(b"{\"base\""))
            .collect();
        // the newest records, within the record count and a quarter of the
        // compaction size, so the kept tail starts no compaction of its own
        let budget = self.compact_bytes / 4;
        let mut kept_bytes: u64 = 0;
        let mut keep = lines.len();
        while keep > 0 && lines.len() - keep < self.keep_records {
            let size =
                u64::try_from(lines[keep - 1].len() + 1).unwrap_or(u64::MAX);
            if kept_bytes.saturating_add(size) > budget {
                break;
            }
            kept_bytes += size;
            keep -= 1;
        }
        let mut next = json::bytes(&json!({ "base": self.seq }));
        next.push(b'\n');
        for line in &lines[keep..] {
            next.extend_from_slice(line);
            next.push(b'\n');
        }
        self.journal_bytes = u64::try_from(next.len()).unwrap_or(u64::MAX);
        io::replace(&journal, &next).await?;
        self.base = self.seq;
        self.journal_records = lines.len() - keep;
        Ok(())
    }

    /// Gives the lock back and leaves the store as it stands.
    pub async fn release(mut self) -> Result<()> {
        self.release_lock().await
    }

    async fn release_lock(&mut self) -> Result<()> {
        match self.lock.take() {
            Some(lock) => lock.release().await,
            None => Ok(()),
        }
    }
}
