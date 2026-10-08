//! The exact integer equijoin of two keyed relations, its transactional
//! deltas and the PCD1 encoding both travel in.
//!
//! A [`Store`] holds the left and the right relation, each indexed by key, and
//! the committed [`Header`]: the sequence of the last delta, the pipeline the
//! predicate belongs to and the predicate itself, `left.value >= minimum`. One
//! [`Delta`] is one transaction. [`Store::apply`] admits the next sequence,
//! answers `false` for an exact replay of the last one and leaves the state
//! untouched on everything else, so a replica that receives a delta twice
//! stays where it is.
//!
//! [`Store::join`] answers every `(left, right)` pair whose keys are equal,
//! NULL keys leaving the join and duplicate keys fanning out, in batches of at
//! most `batch` rows, so a consumer holds one batch at a time.
//!
//! PCD1 is little-endian and length-delimited. A header carries the magic, the
//! sequence, the pipeline, the minimum and the change count; an upsert carries
//! its tag, identity, null flag, key and value; a delete carries its tag and
//! identity. A snapshot is a delta of upserts alone, left rows first, each
//! relation in identity order.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

use ::wasm_direct_core::{
    error::{bail, error},
    primitive::U64Primitive,
    result::Result,
};

use crate::consts::engine::{
    COUNT_OFFSET, DELETE_BYTES, HEADER_BYTES, JOINED_BYTES, MAGIC,
    TAG_LEFT_DELETE, TAG_LEFT_UPSERT, TAG_RIGHT_DELETE, TAG_RIGHT_UPSERT,
    UPSERT_BYTES,
};

/// The relation one change or row belongs to.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Side {
    /// The probing relation, filtered by the predicate.
    #[default]
    Left,
    /// The indexed relation.
    Right,
}

/// One relation row.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Row {
    /// The identity, unique within its relation.
    pub id: u64,
    /// The join key; `None` is SQL NULL and matches zero rows.
    pub key: Option<u64>,
    /// The value the join multiplies.
    pub value: i64,
}

/// One joined pair.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Joined {
    /// The identity of the left row.
    pub left_id: u64,
    /// The identity of the right row.
    pub right_id: u64,
    /// The key both rows share.
    pub key: u64,
    /// The product of both values.
    pub value: i64,
}

/// One change inside a delta.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Change {
    /// Inserts the row, or replaces the row of the same identity.
    Upsert {
        /// The relation the row lands in.
        side: Side,
        /// The row.
        row: Row,
    },
    /// Removes the row of this identity.
    Delete {
        /// The relation the row leaves.
        side: Side,
        /// The identity.
        id: u64,
    },
}

impl Change {
    /// Answers the relation and identity this change addresses.
    #[inline]
    pub const fn identity(&self) -> (Side, u64) {
        match *self {
            Self::Upsert { side, row } => (side, row.id),
            Self::Delete { side, id } => (side, id),
        }
    }
}

/// The committed position of a store and the predicate it answers under.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Header {
    /// The sequence of the last committed delta; zero names the bootstrap.
    pub sequence: u64,
    /// The predicate generation; it grows by one each time the minimum moves.
    pub pipeline: u64,
    /// The predicate `left.value >= minimum`.
    pub minimum: i64,
}

impl Default for Header {
    #[inline]
    fn default() -> Self {
        Self::INITIAL
    }
}

impl Header {
    /// The header of an empty bootstrap: every left value qualifies.
    pub const INITIAL: Self = Self {
        sequence: 0,
        pipeline: 0,
        minimum: i64::MIN,
    };

    /// Answers the header of the delta after this one under `minimum`.
    ///
    /// A new minimum opens the next pipeline; the same minimum stays in this
    /// one.
    #[inline]
    pub const fn next(&self, minimum: i64) -> Self {
        Self {
            sequence: self.sequence.saturating_add(1),
            pipeline: if minimum == self.minimum {
                self.pipeline
            } else {
                self.pipeline.saturating_add(1)
            },
            minimum,
        }
    }

    /// Whether `next` is the header of the delta after this one.
    ///
    /// The sequence grows by exactly one. The pipeline stays and keeps its
    /// minimum, or grows by one and names any minimum.
    #[inline]
    pub const fn leads_to(&self, next: &Self) -> bool {
        let Some(sequence) = self.sequence.checked_add(1) else {
            return false;
        };
        if next.sequence != sequence {
            return false;
        }
        if next.pipeline == self.pipeline {
            return next.minimum == self.minimum;
        }
        matches!(self.pipeline.checked_add(1), Some(pipeline) if pipeline == next.pipeline)
    }

    /// Encodes this header beside `count` changes.
    pub fn encode(&self, count: u64) -> [u8; HEADER_BYTES] {
        let mut bytes = [0; HEADER_BYTES];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4..12].copy_from_slice(&self.sequence.to_le_bytes());
        bytes[12..20].copy_from_slice(&self.pipeline.to_le_bytes());
        bytes[20..28].copy_from_slice(&self.minimum.to_le_bytes());
        bytes[COUNT_OFFSET..].copy_from_slice(&count.to_le_bytes());
        bytes
    }

    /// Decodes one header and the change count beside it.
    pub fn decode(bytes: &[u8; HEADER_BYTES]) -> Result<(Self, u64)> {
        if bytes[..4] != MAGIC {
            bail!(InvalidData, "unknown wire format")
        }
        let header = Self {
            sequence: word(bytes, 4),
            pipeline: word(bytes, 12),
            minimum: word(bytes, 20).cast_signed(),
        };
        Ok((header, word(bytes, COUNT_OFFSET)))
    }
}

/// One transaction: the header it commits and its changes, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Delta {
    /// The header the store holds once the delta commits.
    pub header: Header,
    /// The changes, applied in order.
    pub changes: Vec<Change>,
}

/// One relation, indexed by identity and by key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    rows: BTreeMap<u64, Row>,
    index: BTreeMap<u64, BTreeSet<u64>>,
}

impl Table {
    /// Answers an empty relation.
    #[inline]
    pub const fn new() -> Self {
        Self {
            rows: BTreeMap::new(),
            index: BTreeMap::new(),
        }
    }

    /// Answers how many rows the relation holds.
    #[inline]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether the relation holds zero rows.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Answers the row of this identity, where the relation holds one.
    #[inline]
    pub fn get(&self, id: u64) -> Option<&Row> {
        self.rows.get(&id)
    }

    /// Answers every row in identity order.
    #[inline]
    pub fn rows(&self) -> impl Iterator<Item = &Row> {
        self.rows.values()
    }

    /// Inserts the row, replacing the row of the same identity.
    pub fn put(&mut self, row: Row) {
        self.remove(row.id);
        if let Some(key) = row.key {
            self.index.entry(key).or_default().insert(row.id);
        }
        self.rows.insert(row.id, row);
    }

    /// Removes the row of this identity, where the relation holds one.
    pub fn remove(&mut self, id: u64) {
        let Some(Row { key: Some(key), .. }) = self.rows.remove(&id) else {
            return;
        };
        if let Some(ids) = self.index.get_mut(&key) {
            ids.remove(&id);
            if ids.is_empty() {
                self.index.remove(&key);
            }
        }
    }

    /// Answers every row of this key in identity order.
    fn matching(&self, key: u64) -> impl Iterator<Item = &Row> {
        self.index
            .get(&key)
            .into_iter()
            .flatten()
            .filter_map(|id| self.rows.get(id))
    }
}

/// Both relations and the committed header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Store {
    /// The left relation.
    pub left: Table,
    /// The right relation.
    pub right: Table,
    /// The committed header.
    pub header: Header,
    /// The last committed delta, which an exact replay matches.
    last: Option<Delta>,
}

impl Store {
    /// Answers an empty store at [`Header::INITIAL`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            left: Table::new(),
            right: Table::new(),
            header: Header::INITIAL,
            last: None,
        }
    }

    /// Answers the relation on `side`.
    #[inline]
    pub const fn table(&self, side: Side) -> &Table {
        match side {
            Side::Left => &self.left,
            Side::Right => &self.right,
        }
    }

    /// Answers the relation on `side` for a change.
    #[inline]
    pub const fn table_mut(&mut self, side: Side) -> &mut Table {
        match side {
            Side::Left => &mut self.left,
            Side::Right => &mut self.right,
        }
    }

    /// Answers whether `delta` commits: `true` for the next transaction,
    /// `false` for an exact replay of the last one.
    ///
    /// Every other delta is an error: a gap, a stale or a changed replay, or
    /// a predicate that moves inside its pipeline.
    pub fn admits(&self, delta: &Delta) -> Result<bool> {
        if delta.header.sequence == self.header.sequence
            && self.last.as_ref() == Some(delta)
        {
            return Ok(false);
        }
        if !self.header.leads_to(&delta.header) {
            bail!(
                InvalidData,
                "delta {:?} after committed {:?}",
                delta.header,
                self.header,
            )
        }
        Ok(true)
    }

    /// Commits `delta` and answers whether it changed the store.
    ///
    /// The admission precedes every write, so a delta commits whole.
    pub fn apply(&mut self, delta: &Delta) -> Result<bool> {
        if !self.admits(delta)? {
            return Ok(false);
        }
        for change in &delta.changes {
            match *change {
                Change::Upsert { side, row } => self.table_mut(side).put(row),
                Change::Delete { side, id } => self.table_mut(side).remove(id),
            }
        }
        self.header = delta.header;
        self.last = Some(delta.clone());
        Ok(true)
    }

    /// Runs the join and hands its rows to `emit` in batches of at most
    /// `batch` rows; answers how many rows it produced.
    ///
    /// Left rows run in identity order, and each one meets its right rows in
    /// identity order. A failure of `emit` ends the join with that failure.
    pub fn join(
        &self,
        batch: usize,
        mut emit: impl FnMut(&[Joined]) -> Result<()>,
    ) -> Result<u64> {
        if batch == 0 {
            bail!(InvalidInput, "a join batch holds at least one row")
        }
        let mut rows = Vec::with_capacity(batch);
        let mut count = 0_u64;
        for left in self.left.rows() {
            if left.value < self.header.minimum {
                continue;
            }
            let Some(key) = left.key else {
                continue;
            };
            for right in self.right.matching(key) {
                rows.push(Joined {
                    left_id: left.id,
                    right_id: right.id,
                    key,
                    value: product(left.value, right.value)?,
                });
                count = count.saturating_add(1);
                if rows.len() == batch {
                    emit(&rows)?;
                    rows.clear();
                }
            }
        }
        if !rows.is_empty() {
            emit(&rows)?;
        }
        Ok(count)
    }

    /// Answers the store as one snapshot delta at its header.
    pub fn snapshot(&self) -> Delta {
        let left = self.left.rows().map(|&row| Change::Upsert {
            side: Side::Left,
            row,
        });
        let right = self.right.rows().map(|&row| Change::Upsert {
            side: Side::Right,
            row,
        });
        Delta {
            header: self.header,
            changes: left.chain(right).collect(),
        }
    }

    /// Answers the store a snapshot delta describes.
    pub fn from_snapshot(snapshot: &Delta) -> Result<Self> {
        let mut store = Self::new();
        for change in &snapshot.changes {
            let Change::Upsert { side, row } = *change else {
                bail!(InvalidData, "a snapshot holds upserts alone")
            };
            let table = store.table_mut(side);
            if table.get(row.id).is_some() {
                bail!(InvalidData, "snapshot row {} repeats", row.id)
            }
            table.put(row);
        }
        store.header = snapshot.header;
        Ok(store)
    }

    /// Restores the last committed delta, so its exact replay keeps the state
    /// after a restart.
    pub fn restore_last(&mut self, delta: Delta) -> Result<()> {
        if delta.header != self.header {
            bail!(
                InvalidData,
                "last delta {:?} beside snapshot {:?}",
                delta.header,
                self.header,
            )
        }
        self.last = Some(delta);
        Ok(())
    }
}

/// One group of the grouped join: its row count and value sum.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Group {
    /// The joined rows of the key.
    pub rows: u64,
    /// The sum of their values.
    pub sum: i128,
}

/// The second operator over a join: its row count, its value sum and one
/// [`Group`] per key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// The joined rows.
    pub rows: u64,
    /// The sum of every joined value.
    pub sum: i128,
    /// The groups by key.
    pub groups: BTreeMap<u64, Group>,
}

impl Summary {
    /// Folds one batch of joined rows.
    pub fn consume(&mut self, rows: &[Joined]) -> Result<()> {
        for row in rows {
            let value = i128::from(row.value);
            self.rows = self.rows.saturating_add(1);
            self.sum = self
                .sum
                .checked_add(value)
                .ok_or_else(|| error!(InvalidData, "sum overflow"))?;
            let group = self.groups.entry(row.key).or_default();
            group.rows = group.rows.saturating_add(1);
            group.sum = group
                .sum
                .checked_add(value)
                .ok_or_else(|| error!(InvalidData, "group sum overflow"))?;
        }
        Ok(())
    }
}

/// Answers the product of two values.
#[inline]
fn product(left: i64, right: i64) -> Result<i64> {
    left.checked_mul(right)
        .ok_or_else(|| error!(InvalidData, "join product overflow"))
}

/// Reads the little-endian word at `at`.
#[inline]
fn word(bytes: &[u8], at: usize) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(word)
}

/// Encodes one upsert.
pub fn encode_upsert(side: Side, row: &Row) -> [u8; UPSERT_BYTES] {
    let mut bytes = [0; UPSERT_BYTES];
    bytes[0] = match side {
        Side::Left => TAG_LEFT_UPSERT,
        Side::Right => TAG_RIGHT_UPSERT,
    };
    bytes[1..9].copy_from_slice(&row.id.to_le_bytes());
    bytes[9] = u8::from(row.key.is_some());
    bytes[10..18].copy_from_slice(&row.key.unwrap_or(0).to_le_bytes());
    bytes[18..].copy_from_slice(&row.value.to_le_bytes());
    bytes
}

/// Decodes one upsert.
///
/// The null flag is zero or one, and a NULL key encodes as zero, so every
/// row has exactly one encoding.
pub fn decode_upsert(bytes: &[u8; UPSERT_BYTES]) -> Result<(Side, Row)> {
    let side = match bytes[0] {
        TAG_LEFT_UPSERT => Side::Left,
        TAG_RIGHT_UPSERT => Side::Right,
        tag => bail!(InvalidData, "upsert tag {tag}"),
    };
    let key = word(bytes, 10);
    let key = match bytes[9] {
        0 if key == 0 => None,
        1 => Some(key),
        flag => bail!(InvalidData, "null flag {flag} beside key {key}"),
    };
    let row = Row {
        id: word(bytes, 1),
        key,
        value: word(bytes, 18).cast_signed(),
    };
    Ok((side, row))
}

/// Encodes one delta.
pub fn encode(delta: &Delta) -> Vec<u8> {
    let mut bytes =
        Vec::with_capacity(HEADER_BYTES + delta.changes.len() * UPSERT_BYTES);
    bytes.extend_from_slice(&delta.header.encode(delta.changes.len().to_u64()));
    for change in &delta.changes {
        match *change {
            Change::Upsert { side, row } => {
                bytes.extend_from_slice(&encode_upsert(side, &row));
            }
            Change::Delete { side, id } => {
                bytes.push(match side {
                    Side::Left => TAG_LEFT_DELETE,
                    Side::Right => TAG_RIGHT_DELETE,
                });
                bytes.extend_from_slice(&id.to_le_bytes());
            }
        }
    }
    bytes
}

/// Decodes one delta, every byte of `bytes` included.
pub fn decode(bytes: &[u8]) -> Result<Delta> {
    let Some((header, mut rest)) = bytes.split_first_chunk::<HEADER_BYTES>()
    else {
        bail!(UnexpectedEof, "truncated delta header")
    };
    let (header, count) = Header::decode(header)?;
    if count > (rest.len() / DELETE_BYTES).to_u64() {
        bail!(InvalidData, "{count} changes in {} bytes", rest.len())
    }
    let mut changes = Vec::new();
    for _ in 0..count {
        let change = match rest.first().copied() {
            Some(TAG_LEFT_UPSERT | TAG_RIGHT_UPSERT) => {
                let Some((upsert, tail)) =
                    rest.split_first_chunk::<UPSERT_BYTES>()
                else {
                    bail!(UnexpectedEof, "truncated upsert")
                };
                rest = tail;
                let (side, row) = decode_upsert(upsert)?;
                Change::Upsert { side, row }
            }
            Some(tag @ (TAG_LEFT_DELETE | TAG_RIGHT_DELETE)) => {
                let Some((delete, tail)) =
                    rest.split_first_chunk::<DELETE_BYTES>()
                else {
                    bail!(UnexpectedEof, "truncated delete")
                };
                rest = tail;
                Change::Delete {
                    side: if tag == TAG_LEFT_DELETE {
                        Side::Left
                    } else {
                        Side::Right
                    },
                    id: word(delete, 1),
                }
            }
            Some(tag) => bail!(InvalidData, "change tag {tag}"),
            None => bail!(UnexpectedEof, "truncated delta"),
        };
        changes.push(change);
    }
    if !rest.is_empty() {
        bail!(InvalidData, "{} bytes trail the delta", rest.len())
    }
    Ok(Delta { header, changes })
}

/// Encodes joined rows into `bytes`.
pub fn encode_rows_into(rows: &[Joined], bytes: &mut Vec<u8>) {
    bytes.reserve(rows.len() * JOINED_BYTES);
    for row in rows {
        for word in [
            row.left_id,
            row.right_id,
            row.key,
            row.value.cast_unsigned(),
        ] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
    }
}

/// Encodes joined rows.
pub fn encode_rows(rows: &[Joined]) -> Vec<u8> {
    let mut bytes = Vec::new();
    encode_rows_into(rows, &mut bytes);
    bytes
}

/// Decodes joined rows.
pub fn decode_rows(bytes: &[u8]) -> Result<Vec<Joined>> {
    let (rows, rest) = bytes.as_chunks::<JOINED_BYTES>();
    if !rest.is_empty() {
        bail!(InvalidData, "a partial joined row")
    }
    Ok(rows
        .iter()
        .map(|row| Joined {
            left_id: word(row, 0),
            right_id: word(row, 8),
            key: word(row, 16),
            value: word(row, 24).cast_signed(),
        })
        .collect())
}
