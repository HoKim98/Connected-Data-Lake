//! The generated relations and the mutation cycles every placement path
//! replays.
//!
//! [`generate`] builds both relations from [`Dimensions`]: left row `i` keys
//! on `i % keys` (every 97th one NULL) with value `i % 1000`, right row `i`
//! keys on `i % keys` with value `1 + i % 7`. [`Mutations`] names how each
//! cycle changes them, and [`mutation`] answers the delta of one cycle from
//! the header before it and the [`Extent`] of the bootstrap relations, so a
//! source and every strategy that follows it replay the same transactions.

use alloc::vec::Vec;

use ::serde::{Deserialize, Serialize};
use ::wasm_direct_core::{error::bail, result::Result};

use crate::{
    consts::workload::{
        DELETE_EVERY, EVEN_MINIMUM, INSERTED_LEFT_VALUE, LEFT_VALUE_MODULUS,
        MOVED_RIGHT_VALUE, NULL_KEY_EVERY, ODD_MINIMUM, POINT_EVEN_KEY,
        POINT_INSERTED_VALUE, POINT_KEY, POINT_OPEN_MINIMUM, POINT_RIGHT_VALUE,
        POINT_SELECTIVE_MINIMUM, POINT_UPDATED_VALUE, RIGHT_VALUE_MODULUS,
        STANDARD_KEYS, STANDARD_LEFT, STANDARD_RIGHT, TRANSITION_EVERY,
    },
    engine::{Change, Delta, Header, Row, Side, Store},
};

/// The sizes of the generated relations.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
pub struct Dimensions {
    /// Rows of the left relation.
    pub left: u64,
    /// Rows of the right relation.
    pub right: u64,
    /// Distinct join keys.
    pub keys: u64,
}

impl Dimensions {
    /// The relations the placement-cost runners generate by default.
    pub const STANDARD: Self = Self {
        left: STANDARD_LEFT,
        right: STANDARD_RIGHT,
        keys: STANDARD_KEYS,
    };

    /// Answers the extent of the relations these dimensions generate.
    #[inline]
    pub const fn extent(&self) -> Extent {
        Extent {
            left: self.left,
            right: self.right,
        }
    }
}

/// The row counts of the bootstrap relations a mutation addresses.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
pub struct Extent {
    /// Rows of the left relation.
    pub left: u64,
    /// Rows of the right relation.
    pub right: u64,
}

/// How each cycle changes the relations.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
pub enum Mutations {
    /// Cycle `c` rewrites `changed` left rows from row `c * changed` on,
    /// deleting every 11th, moves right row `c % right` to key
    /// `(c + 1) % keys`, inserts left row `left + c`, and every third cycle
    /// moves the predicate between 100 and 400.
    Spread {
        /// Left rows one cycle rewrites.
        changed: u64,
        /// Distinct join keys the rewritten rows land on.
        keys: u64,
    },
    /// Cycle `c` deletes left row `c`, moves right row 0 to key 1, inserts
    /// left row `left + c` on key 1, moves left row 0 between NULL and key 2,
    /// and every third cycle selects `left.value >= 1000000`; the other
    /// cycles select `left.value >= 0`.
    Point,
}

/// Generates both relations at [`Header::INITIAL`].
pub fn generate(dimensions: &Dimensions) -> Result<Store> {
    let Dimensions { left, right, keys } = *dimensions;
    if left == 0 || right == 0 || keys == 0 {
        bail!(InvalidInput, "generated relations hold rows and keys")
    }
    let mut store = Store::new();
    for id in 0..left {
        store.left.put(Row {
            id,
            key: (!id.is_multiple_of(NULL_KEY_EVERY)).then_some(id % keys),
            value: value(id % LEFT_VALUE_MODULUS)?,
        });
    }
    for id in 0..right {
        store.right.put(Row {
            id,
            key: Some(id % keys),
            value: value(1 + id % RIGHT_VALUE_MODULUS)?,
        });
    }
    Ok(store)
}

/// Answers the delta of `cycle` after `header`.
pub fn mutation(
    mutations: &Mutations,
    header: &Header,
    extent: &Extent,
    cycle: u64,
) -> Result<Delta> {
    match *mutations {
        Mutations::Spread { changed, keys } => {
            spread(header, extent, changed, keys, cycle)
        }
        Mutations::Point => point(header, extent, cycle),
    }
}

/// Answers the deltas of cycles `1..=cycles` after `header`.
pub fn mutations(
    mutations: &Mutations,
    header: &Header,
    extent: &Extent,
    cycles: u64,
) -> Result<Vec<Delta>> {
    let mut header = *header;
    let mut deltas = Vec::new();
    for cycle in 1..=cycles {
        let delta = mutation(mutations, &header, extent, cycle)?;
        header = delta.header;
        deltas.push(delta);
    }
    Ok(deltas)
}

/// Answers one spread cycle.
fn spread(
    header: &Header,
    extent: &Extent,
    changed: u64,
    keys: u64,
    cycle: u64,
) -> Result<Delta> {
    if extent.left == 0 || extent.right == 0 || keys == 0 {
        bail!(InvalidInput, "spread cycles address rows and keys")
    }
    if changed > extent.left {
        bail!(
            InvalidInput,
            "{changed} changed rows of {} left rows",
            extent.left,
        )
    }
    let mut changes = Vec::new();
    let start = cycle.wrapping_mul(changed);
    for position in 0..changed {
        let id = start.wrapping_add(position) % extent.left;
        changes.push(if position.is_multiple_of(DELETE_EVERY) {
            Change::Delete {
                side: Side::Left,
                id,
            }
        } else {
            let moved = id.wrapping_add(cycle);
            Change::Upsert {
                side: Side::Left,
                row: Row {
                    id,
                    key: Some(moved % keys),
                    value: value(moved % LEFT_VALUE_MODULUS)?,
                },
            }
        });
    }
    changes.push(Change::Upsert {
        side: Side::Right,
        row: Row {
            id: cycle % extent.right,
            key: Some(cycle.wrapping_add(1) % keys),
            value: MOVED_RIGHT_VALUE,
        },
    });
    changes.push(Change::Upsert {
        side: Side::Left,
        row: Row {
            id: extent.left.saturating_add(cycle),
            key: Some(cycle % keys),
            value: INSERTED_LEFT_VALUE,
        },
    });
    let minimum = if !cycle.is_multiple_of(TRANSITION_EVERY) {
        header.minimum
    } else if cycle.is_multiple_of(2) {
        EVEN_MINIMUM
    } else {
        ODD_MINIMUM
    };
    Ok(Delta {
        header: header.next(minimum),
        changes,
    })
}

/// Answers one point cycle.
fn point(header: &Header, extent: &Extent, cycle: u64) -> Result<Delta> {
    let step = value(cycle)?;
    let changes = Vec::from([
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
                id: extent.left.saturating_add(cycle),
                key: Some(POINT_KEY),
                value: POINT_INSERTED_VALUE.saturating_add(step),
            },
        },
        Change::Upsert {
            side: Side::Left,
            row: Row {
                id: 0,
                key: cycle.is_multiple_of(2).then_some(POINT_EVEN_KEY),
                value: POINT_UPDATED_VALUE.saturating_add(step),
            },
        },
    ]);
    let minimum = if cycle.is_multiple_of(TRANSITION_EVERY) {
        POINT_SELECTIVE_MINIMUM
    } else {
        POINT_OPEN_MINIMUM
    };
    Ok(Delta {
        header: header.next(minimum),
        changes,
    })
}

/// Answers one generated value.
#[inline]
fn value(raw: u64) -> Result<i64> {
    i64::try_from(raw).or_else(|_| bail!(InvalidInput, "value {raw}"))
}
