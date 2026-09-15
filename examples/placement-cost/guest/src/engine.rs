//! Exact integer equijoin, bounded output batches, and atomic incremental
//! replicas. No runtime, transport, random generator, or timing policy is
//! hidden here.
extern crate alloc;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: u64,
    pub key: Option<u64>,
    pub value: i64,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Joined {
    pub left_id: u64,
    pub right_id: u64,
    pub key: u64,
    pub value: i64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Upsert { right: bool, row: Row },
    Delete { right: bool, id: u64 },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delta {
    pub sequence: u64,
    pub pipeline: u64,
    pub minimum: i64,
    pub changes: Vec<Change>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    pub rows: BTreeMap<u64, Row>,
    index: BTreeMap<u64, BTreeSet<u64>>,
}
impl Table {
    pub fn new() -> Self {
        Self {
            rows: BTreeMap::new(),
            index: BTreeMap::new(),
        }
    }

    fn remove(&mut self, id: u64) {
        if let Some(row) = self.rows.remove(&id) {
            if let Some(key) = row.key {
                let ids =
                    self.index.get_mut(&key).expect("row/index invariant");
                ids.remove(&id);
                if ids.is_empty() {
                    self.index.remove(&key);
                }
            }
        }
    }

    pub fn put(&mut self, row: Row) {
        self.remove(row.id);
        if let Some(key) = row.key {
            self.index.entry(key).or_default().insert(row.id);
        }
        self.rows.insert(row.id, row);
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Store {
    pub left: Table,
    pub right: Table,
    pub sequence: u64,
    pub pipeline: u64,
    pub minimum: i64,
    last: Option<Delta>,
}
impl Store {
    pub fn new() -> Self {
        Self {
            left: Table::new(),
            right: Table::new(),
            sequence: 0,
            pipeline: 0,
            minimum: i64::MIN,
            last: None,
        }
    }

    /// Validate before mutation. Exact last-message replay is a no-op; a
    /// changed duplicate, sequence gap, or stale pipeline is an error. One
    /// message is a transaction.
    pub fn validate(&self, delta: &Delta) -> Result<bool, &'static str> {
        if delta.sequence == self.sequence && self.last.as_ref() == Some(delta)
        {
            return Ok(false);
        }
        if Some(delta.sequence) != self.sequence.checked_add(1) {
            return Err(
                "delta sequence gap, stale message, or conflicting replay",
            );
        }
        if delta.pipeline < self.pipeline
            || delta.pipeline > self.pipeline.saturating_add(1)
        {
            return Err("invalid pipeline transition");
        }
        if delta.pipeline == self.pipeline && delta.minimum != self.minimum {
            return Err("predicate change requires pipeline transition");
        }
        Ok(true)
    }

    pub fn apply(&mut self, delta: &Delta) -> Result<bool, &'static str> {
        if !self.validate(delta)? {
            return Ok(false);
        }
        // All validation precedes writes; allocation failure aborts the
        // process, as with the surrounding allocator, rather than
        // reporting a committed transaction.
        for change in &delta.changes {
            match change {
                Change::Upsert { right, row } => {
                    (if *right {
                        &mut self.right
                    } else {
                        &mut self.left
                    })
                    .put(row.clone());
                }
                Change::Delete { right, id } => {
                    (if *right {
                        &mut self.right
                    } else {
                        &mut self.left
                    })
                    .remove(*id);
                }
            }
        }
        self.sequence = delta.sequence;
        self.pipeline = delta.pipeline;
        self.minimum = delta.minimum;
        self.last = Some(delta.clone());
        Ok(true)
    }

    /// Indexed equijoin with SQL-style NULL non-matching and duplicate-key
    /// fanout. At most batch_rows joined rows are buffered. Consumer
    /// failures propagate.
    pub fn join<E>(
        &self,
        batch_rows: usize,
        mut emit: impl FnMut(&[Joined]) -> Result<(), E>,
    ) -> Result<u64, JoinError<E>> {
        if batch_rows == 0 {
            return Err(JoinError::InvalidBatch);
        }
        let mut batch = Vec::with_capacity(batch_rows);
        let mut count = 0u64;
        for left in self.left.rows.values() {
            if left.value < self.minimum {
                continue;
            }
            if let Some(key) = left.key {
                if let Some(ids) = self.right.index.get(&key) {
                    for id in ids {
                        let right = &self.right.rows[id];
                        let value = left
                            .value
                            .checked_mul(right.value)
                            .ok_or(JoinError::Overflow)?;
                        batch.push(Joined {
                            left_id: left.id,
                            right_id: right.id,
                            key,
                            value,
                        });
                        count =
                            count.checked_add(1).ok_or(JoinError::Overflow)?;
                        if batch.len() == batch_rows {
                            emit(&batch).map_err(JoinError::Consumer)?;
                            batch.clear();
                        }
                    }
                }
            }
        }
        if !batch.is_empty() {
            emit(&batch).map_err(JoinError::Consumer)?;
        }
        Ok(count)
    }

    /// Optional second operator consumes the full join as batches and groups by
    /// key.
    pub fn grouped(
        &self,
        batch_rows: usize,
    ) -> Result<BTreeMap<u64, (u64, i128)>, JoinError<&'static str>> {
        let mut groups: BTreeMap<u64, (u64, i128)> = BTreeMap::new();
        self.join(batch_rows, |batch| {
            for row in batch {
                let x = groups.entry(row.key).or_default();
                x.0 = x.0.checked_add(1).ok_or("group count overflow")?;
                x.1 =
                    x.1.checked_add(i128::from(row.value))
                        .ok_or("group sum overflow")?;
            }
            Ok(())
        })?;
        Ok(groups)
    }

    pub fn snapshot(&self) -> Delta {
        Delta {
            sequence: self.sequence,
            pipeline: self.pipeline,
            minimum: self.minimum,
            changes: self
                .left
                .rows
                .values()
                .map(|row| Change::Upsert {
                    right: false,
                    row: row.clone(),
                })
                .chain(self.right.rows.values().map(|row| Change::Upsert {
                    right: true,
                    row: row.clone(),
                }))
                .collect(),
        }
    }

    /// Restore duplicate detection from the retained committed transaction.
    pub fn restore_last(&mut self, delta: Delta) -> Result<(), &'static str> {
        if delta.sequence != self.sequence
            || delta.pipeline != self.pipeline
            || delta.minimum != self.minimum
        {
            return Err("snapshot/last transaction metadata mismatch");
        }
        self.last = Some(delta);
        Ok(())
    }

    pub fn from_snapshot(snapshot: &Delta) -> Result<Self, &'static str> {
        let mut s = Self::new();
        for c in &snapshot.changes {
            match c {
                Change::Upsert { right, row } => {
                    let table = if *right { &mut s.right } else { &mut s.left };
                    if table.rows.contains_key(&row.id) {
                        return Err("duplicate snapshot row identity");
                    }
                    table.put(row.clone());
                }
                Change::Delete { .. } => {
                    return Err("snapshot contains delete");
                }
            }
        }
        s.sequence = snapshot.sequence;
        s.pipeline = snapshot.pipeline;
        s.minimum = snapshot.minimum;
        Ok(s)
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum JoinError<E> {
    InvalidBatch,
    Overflow,
    Consumer(E),
}

// Length-delimited, little-endian wire representation. Integers are exact;
// null flags and operation tags are checked rather than guessed.
pub fn encode(delta: &Delta) -> Vec<u8> {
    let mut b = Vec::with_capacity(40 + delta.changes.len() * 27);
    b.extend_from_slice(b"PCD1");
    b.extend_from_slice(&delta.sequence.to_le_bytes());
    b.extend_from_slice(&delta.pipeline.to_le_bytes());
    b.extend_from_slice(&delta.minimum.to_le_bytes());
    b.extend_from_slice(&(delta.changes.len() as u64).to_le_bytes());
    for c in &delta.changes {
        match c {
            Change::Upsert { right, row } => {
                b.push(if *right { 1 } else { 0 });
                b.extend_from_slice(&row.id.to_le_bytes());
                b.push(u8::from(row.key.is_some()));
                b.extend_from_slice(&row.key.unwrap_or(0).to_le_bytes());
                b.extend_from_slice(&row.value.to_le_bytes());
            }
            Change::Delete { right, id } => {
                b.push(if *right { 3 } else { 2 });
                b.extend_from_slice(&id.to_le_bytes());
            }
        }
    }
    b
}
struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.p.checked_add(n).ok_or("wire length overflow")?;
        let x = self.b.get(self.p..end).ok_or("truncated message")?;
        self.p = end;
        Ok(x)
    }

    fn u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn byte(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }
}
pub fn decode(b: &[u8]) -> Result<Delta, &'static str> {
    let mut r = Reader { b, p: 0 };
    if r.take(4)? != b"PCD1" {
        return Err("unknown wire format");
    }
    let sequence = r.u64()?;
    let pipeline = r.u64()?;
    let minimum = r.u64()? as i64;
    let n = r.u64()?;
    if n > ((b.len() - r.p) / 9) as u64 {
        return Err("impossible operation count");
    }
    let mut changes = Vec::new();
    for _ in 0..n {
        let tag = r.byte()?;
        let id = r.u64()?;
        changes.push(match tag {
            0 | 1 => {
                let flag = r.byte()?;
                if flag > 1 {
                    return Err("invalid null flag");
                }
                let key = r.u64()?;
                if flag == 0 && key != 0 {
                    return Err("noncanonical null key");
                }
                let value = r.u64()? as i64;
                Change::Upsert {
                    right: tag == 1,
                    row: Row {
                        id,
                        key: if flag == 1 { Some(key) } else { None },
                        value,
                    },
                }
            }
            2 | 3 => Change::Delete {
                right: tag == 3,
                id,
            },
            _ => return Err("invalid operation tag"),
        });
    }
    if r.p != b.len() {
        return Err("trailing message bytes");
    }
    Ok(Delta {
        sequence,
        pipeline,
        minimum,
        changes,
    })
}
pub fn encode_rows(rows: &[Joined]) -> Vec<u8> {
    let mut b = Vec::with_capacity(rows.len() * 32);
    for r in rows {
        for x in [r.left_id, r.right_id, r.key, r.value as u64] {
            b.extend_from_slice(&x.to_le_bytes());
        }
    }
    b
}
pub fn decode_rows(b: &[u8]) -> Result<Vec<Joined>, &'static str> {
    if b.len() % 32 != 0 {
        return Err("partial result row");
    }
    let mut r = Reader { b, p: 0 };
    let mut rows = Vec::with_capacity(b.len() / 32);
    while r.p < b.len() {
        rows.push(Joined {
            left_id: r.u64()?,
            right_id: r.u64()?,
            key: r.u64()?,
            value: r.u64()? as i64,
        });
    }
    Ok(rows)
}
