//! The generated relations and the mutation cycles.
//!
//! Left row `i` carries key `i % keys`, NULL on every 97th row, and value
//! `i % 1000`; right row `i` carries key `i % keys` and value `1 + i % 7`.
//! Cycle `c` commits one delta: [`Mutations::Spread`] rewrites `changed`
//! left rows from row `c * changed` on (every 11th one deleted), moves the
//! key of right row `c % right`, inserts left row `left + c`, and moves the
//! minimum between 100 and 400 every third cycle. [`Mutations::Point`]
//! deletes left row `c`, moves right row 0 to key 1, inserts left row
//! `left + c` on key 1 and swings left row 0 between NULL and key 2; every
//! third cycle reads values from 1,000,000 on and the others every value.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::bail, result::Result};

use crate::{
    consts::workload::{
        DELETE_EVERY, HIGH_MINIMUM, LOW_MINIMUM, NULL_EVERY, PHASE_CYCLES,
        POINT_INSERT_VALUE, POINT_KEY, POINT_OPEN, POINT_RIGHT_VALUE,
        POINT_SELECTIVE, POINT_SWING_KEY, POINT_SWING_VALUE,
        RIGHT_VALUE_MODULUS, VALUE_MODULUS,
    },
    engine::{Change, Delta, Row, Side, State},
};

/// The sizes of the generated relations, and the key range of every
/// mutation.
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
pub struct Dimensions {
    /// Left rows.
    pub left: u64,
    /// Right rows.
    pub right: u64,
    /// Distinct keys.
    pub keys: u64,
}

impl Dimensions {
    /// Answers the generated relations at sequence zero under `minimum`,
    /// each relation built in one bulk load of its rows in identity order.
    pub fn generate(&self, minimum: i64) -> Result<State> {
        if self.keys == 0 {
            bail!(InvalidInput, "the relations draw keys from one key on")
        }
        Ok(State {
            minimum,
            left: (0..self.left)
                .map(|id| (id, self.left_row(id, id)))
                .collect(),
            right: (0..self.right)
                .map(|id| (id, self.right_row(id, id)))
                .collect(),
            ..State::default()
        })
    }

    /// Answers left row `id` drawn from `seed`: key `seed % keys`, NULL on
    /// every 97th seed, and value `seed % 1000`.
    const fn left_row(&self, id: u64, seed: u64) -> Row {
        Row {
            id,
            key: if (seed + 1).is_multiple_of(NULL_EVERY) {
                None
            } else {
                Some(seed % self.keys)
            },
            value: (seed % VALUE_MODULUS).cast_signed(),
        }
    }

    /// Answers right row `id` drawn from `seed`: key `seed % keys` and value
    /// `1 + seed % 7`.
    const fn right_row(&self, id: u64, seed: u64) -> Row {
        Row {
            id,
            key: Some(seed % self.keys),
            value: (1 + seed % RIGHT_VALUE_MODULUS).cast_signed(),
        }
    }
}

/// The mutation cycles one measurement replays.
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
#[cfg_attr(feature = "clap", derive(::clap::ValueEnum))]
#[serde(rename_all = "snake_case")]
pub enum Mutations {
    /// Rewrites `changed` left rows of every cycle and moves the minimum
    /// between two levels.
    #[default]
    Spread,
    /// Four single-row changes per cycle over a few fixed keys.
    Point,
}

impl Mutations {
    /// Answers the minimum cycle `cycle` reads; cycle zero is the bootstrap.
    pub const fn minimum(&self, cycle: u64) -> i64 {
        match self {
            Self::Spread => {
                if (cycle / PHASE_CYCLES).is_multiple_of(2) {
                    LOW_MINIMUM
                } else {
                    HIGH_MINIMUM
                }
            }
            Self::Point => {
                if cycle > 0 && cycle.is_multiple_of(PHASE_CYCLES) {
                    POINT_SELECTIVE
                } else {
                    POINT_OPEN
                }
            }
        }
    }

    /// Answers the delta of cycle `cycle` over relations that started at
    /// `dimensions`, a spread cycle rewriting `changed` left rows.
    pub fn delta(
        &self,
        cycle: u64,
        dimensions: &Dimensions,
        changed: u64,
    ) -> Result<Delta> {
        let Dimensions { left, right, keys } = *dimensions;
        if left == 0 || right == 0 || keys == 0 {
            bail!(InvalidInput, "a cycle changes rows of both relations")
        }
        let inserted = left.saturating_add(cycle);
        let changes = match *self {
            Self::Spread => {
                let first = cycle.wrapping_mul(changed);
                let moved = cycle % right;
                (0..changed)
                    .map(|offset| {
                        let id = first.wrapping_add(offset) % left;
                        let seed = id.wrapping_add(cycle);
                        if seed.is_multiple_of(DELETE_EVERY) {
                            Change::Delete {
                                side: Side::Left,
                                id,
                            }
                        } else {
                            Change::Upsert {
                                side: Side::Left,
                                row: dimensions.left_row(id, seed),
                            }
                        }
                    })
                    .chain([
                        Change::Upsert {
                            side: Side::Right,
                            row: dimensions
                                .right_row(moved, moved.wrapping_add(cycle)),
                        },
                        Change::Upsert {
                            side: Side::Left,
                            row: Row {
                                id: inserted,
                                key: Some(cycle % keys),
                                value: (cycle % VALUE_MODULUS).cast_signed(),
                            },
                        },
                    ])
                    .collect()
            }
            Self::Point => {
                let step = cycle.cast_signed();
                Vec::from([
                    Change::Delete {
                        side: Side::Left,
                        id: cycle,
                    },
                    Change::Upsert {
                        side: Side::Right,
                        row: Row {
                            id: 0,
                            key: Some(POINT_KEY),
                            value: POINT_RIGHT_VALUE.saturating_add(step),
                        },
                    },
                    Change::Upsert {
                        side: Side::Left,
                        row: Row {
                            id: inserted,
                            key: Some(POINT_KEY),
                            value: POINT_INSERT_VALUE.saturating_add(step),
                        },
                    },
                    Change::Upsert {
                        side: Side::Left,
                        row: Row {
                            id: 0,
                            key: cycle
                                .is_multiple_of(2)
                                .then_some(POINT_SWING_KEY),
                            value: POINT_SWING_VALUE.saturating_add(step),
                        },
                    },
                ])
            }
        };
        Ok(Delta {
            sequence: cycle,
            minimum: self.minimum(cycle),
            changes,
        })
    }
}
