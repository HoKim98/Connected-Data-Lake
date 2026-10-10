//! Two keyed relations, the deltas that change them and the join over them.
//!
//! The join pairs every left row whose value reaches the minimum with every
//! right row of the same key and answers `left.value * right.value` for each
//! pair. A NULL key pairs with zero rows, and rows of one key pair with every
//! row of that key on the other side.

use alloc::{collections::BTreeMap, vec::Vec};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::bail, primitive::U64Primitive, result::Result};

/// One relation of the join.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    /// The relation the minimum filters.
    #[default]
    Left,
    /// The relation every left row looks its key up in.
    Right,
}

/// One row of a relation.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Row {
    /// The identity of the row within its relation.
    pub id: u64,
    /// The join key; `None` is NULL.
    pub key: Option<u64>,
    /// The value the join multiplies.
    pub value: i64,
}

/// One change a delta carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Change {
    /// Inserts the row, or replaces the row of the same identity.
    Upsert {
        /// The relation of the row.
        side: Side,
        /// The row itself.
        row: Row,
    },
    /// Removes the row of one identity.
    Delete {
        /// The relation of the row.
        side: Side,
        /// The identity of the row.
        id: u64,
    },
}

/// One committed transaction over both relations.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Delta {
    /// The sequence this delta commits; each delta follows its predecessor
    /// by one.
    pub sequence: u64,
    /// The minimum the query reads after this delta.
    pub minimum: i64,
    /// The changes, in the order they apply.
    pub changes: Vec<Change>,
}

/// The rows of one relation by identity.
pub type Table = BTreeMap<u64, Row>;

/// Both relations at one committed sequence.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct State {
    /// The last committed sequence; a fresh state stands at zero.
    pub sequence: u64,
    /// The minimum the query reads at this sequence.
    pub minimum: i64,
    /// The left relation.
    pub left: Table,
    /// The right relation.
    pub right: Table,
}

impl State {
    /// Applies `delta`: the next sequence commits its changes in order, and
    /// the last committed sequence arriving again leaves the state as it
    /// stands.
    pub fn apply(&mut self, delta: &Delta) -> Result<()> {
        if delta.sequence == self.sequence {
            return Ok(());
        }
        if Some(delta.sequence) != self.sequence.checked_add(1) {
            bail!(
                InvalidData,
                "delta {} follows sequence {}",
                delta.sequence,
                self.sequence,
            )
        }
        for change in &delta.changes {
            match *change {
                Change::Upsert { side, row } => {
                    self.table_mut(side).insert(row.id, row);
                }
                Change::Delete { side, id } => {
                    self.table_mut(side).remove(&id);
                }
            }
        }
        self.sequence = delta.sequence;
        self.minimum = delta.minimum;
        Ok(())
    }

    /// Answers the snapshot of this state: the upserts that rebuild it from
    /// empty relations, left rows first and each relation by identity, in
    /// one allocation of every row.
    pub fn snapshot(&self) -> Delta {
        let mut changes = Vec::with_capacity(
            self.left.len().saturating_add(self.right.len()),
        );
        for side in [Side::Left, Side::Right] {
            changes.extend(
                self.table(side)
                    .values()
                    .map(|&row| Change::Upsert { side, row }),
            );
        }
        Delta {
            sequence: self.sequence,
            minimum: self.minimum,
            changes,
        }
    }

    /// Answers the relation of `side`.
    pub const fn table(&self, side: Side) -> &Table {
        match side {
            Side::Left => &self.left,
            Side::Right => &self.right,
        }
    }

    /// Answers the relation of `side` for writing.
    const fn table_mut(&mut self, side: Side) -> &mut Table {
        match side {
            Side::Left => &mut self.left,
            Side::Right => &mut self.right,
        }
    }

    /// Answers every joined row under `left.value >= minimum`, in left
    /// identity order and right identity order within one left row. The
    /// right rows of present keys form one flat index sorted by key and
    /// identity, and every left row finds its key run by binary search.
    pub fn join(&self, minimum: i64) -> Vec<Joined> {
        let mut index = self
            .right
            .values()
            .filter_map(|row| Some((row.key?, row.id, row.value)))
            .collect::<Vec<_>>();
        index.sort_unstable();
        let mut joined = Vec::new();
        for left in self.left.values().filter(|row| row.value >= minimum) {
            let Some(key) = left.key else {
                continue;
            };
            let first = index.partition_point(|&(probe, ..)| probe < key);
            for &(_, right, value) in index
                .get(first..)
                .unwrap_or_default()
                .iter()
                .take_while(|&&(probe, ..)| probe == key)
            {
                joined.push(Joined {
                    left: left.id,
                    right,
                    key,
                    value: i128::from(left.value) * i128::from(value),
                });
            }
        }
        joined
    }
}

/// One row the join answers.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Joined {
    /// The identity of the left row.
    pub left: u64,
    /// The identity of the right row.
    pub right: u64,
    /// The key both rows carry.
    pub key: u64,
    /// The product of both values.
    pub value: i128,
}

/// What a consumer folds the joined rows into.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
)]
pub struct Summary {
    /// The joined rows.
    pub rows: u64,
    /// The distinct keys among them.
    pub groups: u64,
    /// The sum of their values.
    pub sum: i128,
}

impl Summary {
    /// Folds `rows`; the distinct keys come from one sorted pass over a flat
    /// copy of the keys.
    pub fn of(rows: &[Joined]) -> Self {
        let mut keys = rows.iter().map(|row| row.key).collect::<Vec<_>>();
        keys.sort_unstable();
        keys.dedup();
        Self {
            rows: rows.len().to_u64(),
            groups: keys.len().to_u64(),
            sum: rows.iter().map(|row| row.value).sum(),
        }
    }
}
