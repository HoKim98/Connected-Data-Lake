//! The byte encoding of deltas, snapshots and joined rows, little endian.
//!
//! A delta opens with `PCD1`, its sequence, its minimum and its change count
//! (28 bytes). An upsert carries its tag (0 left, 1 right), the identity, the
//! key presence, the key and the value (26 bytes); a delete carries its tag
//! (2 left, 3 right) and the identity (9 bytes). A snapshot is the delta of
//! upserts that rebuilds a state from empty relations. Joined rows open with
//! `PCR1` and their count, then both identities, the key and the 128-bit
//! value of each row (40 bytes).

use alloc::vec::Vec;

use wasm_direct_core::{
    error::{bail, error},
    primitive::U64Primitive,
    result::Result,
};

use crate::{
    consts::snapshot::{
        COUNT_OFFSET, DELTA_HEADER, DELTA_MAGIC, JOINED_BYTES, KEY_ABSENT,
        KEY_PRESENT, ROWS_HEADER, ROWS_MAGIC, TAG_LEFT_DELETE, TAG_LEFT_UPSERT,
        TAG_RIGHT_DELETE, TAG_RIGHT_UPSERT, UPSERT_BYTES,
    },
    engine::{Change, Delta, Joined, Row, Side, State},
};

/// Answers the encoding of `delta`.
pub fn encode(delta: &Delta) -> Vec<u8> {
    let mut writer =
        Writer::with_room(delta.sequence, delta.minimum, delta.changes.len());
    for change in &delta.changes {
        writer.change(change);
    }
    writer.finish()
}

/// Answers the encoding of the snapshot of `state`, row by row straight
/// from its relations: the bytes `encode(&state.snapshot())` answers.
pub fn encode_state(state: &State) -> Vec<u8> {
    let mut writer = Writer::with_room(
        state.sequence,
        state.minimum,
        state.left.len().saturating_add(state.right.len()),
    );
    for side in [Side::Left, Side::Right] {
        for row in state.table(side).values() {
            writer.row(side, row);
        }
    }
    writer.finish()
}

/// Answers the delta `bytes` encodes.
pub fn decode(bytes: &[u8]) -> Result<Delta> {
    let mut reader = Reader { bytes };
    let (sequence, minimum, count) = reader.header()?;
    let mut changes =
        Vec::with_capacity(usize::try_from(count).unwrap_or_default());
    for _ in 0..count {
        changes.push(reader.change()?);
    }
    Ok(Delta {
        sequence,
        minimum,
        changes,
    })
}

/// Answers the state the snapshot `bytes` rebuilds at its sequence, straight
/// from the encoding: the rows of its upserts, the last upsert of one
/// identity winning, each relation built in one bulk load.
pub fn install(bytes: &[u8]) -> Result<State> {
    let mut reader = Reader { bytes };
    let (sequence, minimum, count) = reader.header()?;
    let mut left = Vec::new();
    let mut right = Vec::new();
    for _ in 0..count {
        if let Change::Upsert { side, row } = reader.change()? {
            match side {
                Side::Left => left.push((row.id, row)),
                Side::Right => right.push((row.id, row)),
            }
        }
    }
    Ok(State {
        sequence,
        minimum,
        left: left.into_iter().collect(),
        right: right.into_iter().collect(),
    })
}

/// Answers the encoding of `rows`.
pub fn encode_rows(rows: &[Joined]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(
        ROWS_HEADER.saturating_add(rows.len().saturating_mul(JOINED_BYTES)),
    );
    bytes.extend_from_slice(&ROWS_MAGIC);
    bytes.extend_from_slice(&rows.len().to_u64().to_le_bytes());
    for row in rows {
        bytes.extend_from_slice(&row.left.to_le_bytes());
        bytes.extend_from_slice(&row.right.to_le_bytes());
        bytes.extend_from_slice(&row.key.to_le_bytes());
        bytes.extend_from_slice(&row.value.to_le_bytes());
    }
    bytes
}

/// Answers the joined rows `bytes` encodes.
pub fn decode_rows(bytes: &[u8]) -> Result<Vec<Joined>> {
    let mut reader = Reader { bytes };
    if reader.take::<{ ROWS_MAGIC.len() }>()? != ROWS_MAGIC {
        bail!(InvalidData, "joined rows open with PCR1")
    }
    let count = reader.u64()?;
    let mut rows =
        Vec::with_capacity(usize::try_from(count).unwrap_or_default());
    for _ in 0..count {
        rows.push(Joined {
            left: reader.u64()?,
            right: reader.u64()?,
            key: reader.u64()?,
            value: reader.i128()?,
        });
    }
    Ok(rows)
}

/// Writes one delta change by change, its count settled at the end.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Writer {
    /// The encoding so far.
    bytes: Vec<u8>,
    /// The changes written so far.
    count: u64,
}

impl Writer {
    /// Opens the delta of `sequence` under `minimum`.
    pub fn new(sequence: u64, minimum: i64) -> Self {
        Self::with_room(sequence, minimum, 0)
    }

    /// Opens the delta of `sequence` under `minimum` with room for
    /// `changes` upserts.
    fn with_room(sequence: u64, minimum: i64, changes: usize) -> Self {
        let mut bytes = Vec::with_capacity(
            DELTA_HEADER.saturating_add(changes.saturating_mul(UPSERT_BYTES)),
        );
        bytes.extend_from_slice(&DELTA_MAGIC);
        bytes.extend_from_slice(&sequence.to_le_bytes());
        bytes.extend_from_slice(&minimum.to_le_bytes());
        bytes.extend_from_slice(&0_u64.to_le_bytes());
        Self { bytes, count: 0 }
    }

    /// Writes one change.
    pub fn change(&mut self, change: &Change) {
        match *change {
            Change::Upsert { side, row } => self.row(side, &row),
            Change::Delete { side, id } => {
                self.bytes.push(match side {
                    Side::Left => TAG_LEFT_DELETE,
                    Side::Right => TAG_RIGHT_DELETE,
                });
                self.bytes.extend_from_slice(&id.to_le_bytes());
                self.count = self.count.saturating_add(1);
            }
        }
    }

    /// Writes the upsert of `row` into the relation of `side`.
    pub fn row(&mut self, side: Side, row: &Row) {
        self.bytes.push(match side {
            Side::Left => TAG_LEFT_UPSERT,
            Side::Right => TAG_RIGHT_UPSERT,
        });
        self.bytes.extend_from_slice(&row.id.to_le_bytes());
        self.bytes.push(match row.key {
            Some(_) => KEY_PRESENT,
            None => KEY_ABSENT,
        });
        self.bytes
            .extend_from_slice(&row.key.unwrap_or_default().to_le_bytes());
        self.bytes.extend_from_slice(&row.value.to_le_bytes());
        self.count = self.count.saturating_add(1);
    }

    /// Answers the encoding with its change count in place.
    pub fn finish(mut self) -> Vec<u8> {
        let count = self.count.to_le_bytes();
        if let Some(slot) =
            self.bytes.get_mut(COUNT_OFFSET..COUNT_OFFSET + count.len())
        {
            slot.copy_from_slice(&count);
        }
        self.bytes
    }
}

/// Reads little-endian fields off the front of an encoding.
struct Reader<'a> {
    /// The bytes still unread.
    bytes: &'a [u8],
}

impl Reader<'_> {
    /// Takes the next `N` bytes.
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self
            .bytes
            .split_first_chunk::<N>()
            .ok_or_else(|| error!(InvalidData, "the encoding ends early"))?;
        self.bytes = rest;
        Ok(*head)
    }

    /// Takes one byte.
    fn u8(&mut self) -> Result<u8> {
        Ok(u8::from_le_bytes(self.take()?))
    }

    /// Takes one unsigned 64-bit integer.
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take()?))
    }

    /// Takes one signed 64-bit integer.
    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.take()?))
    }

    /// Takes one signed 128-bit integer.
    fn i128(&mut self) -> Result<i128> {
        Ok(i128::from_le_bytes(self.take()?))
    }

    /// Takes a delta header: the magic, then the sequence, the minimum and
    /// the change count it answers.
    fn header(&mut self) -> Result<(u64, i64, u64)> {
        if self.take::<{ DELTA_MAGIC.len() }>()? != DELTA_MAGIC {
            bail!(InvalidData, "a delta opens with PCD1")
        }
        Ok((self.u64()?, self.i64()?, self.u64()?))
    }

    /// Takes one change: its tag, then the upsert or the delete it opens.
    fn change(&mut self) -> Result<Change> {
        match self.u8()? {
            TAG_LEFT_UPSERT => self.upsert(Side::Left),
            TAG_RIGHT_UPSERT => self.upsert(Side::Right),
            TAG_LEFT_DELETE => self.delete(Side::Left),
            TAG_RIGHT_DELETE => self.delete(Side::Right),
            other => bail!(InvalidData, "change tag {other}"),
        }
    }

    /// Takes the upsert after its tag into the relation of `side`: the
    /// identity, the key presence, the key and the value.
    fn upsert(&mut self, side: Side) -> Result<Change> {
        let id = self.u64()?;
        let present = self.u8()? == KEY_PRESENT;
        let key = self.u64()?;
        let value = self.i64()?;
        Ok(Change::Upsert {
            side,
            row: Row {
                id,
                key: present.then_some(key),
                value,
            },
        })
    }

    /// Takes the delete after its tag from the relation of `side`: the
    /// identity.
    fn delete(&mut self, side: Side) -> Result<Change> {
        Ok(Change::Delete {
            side,
            id: self.u64()?,
        })
    }
}
