//! Capacity classes of run-time extents.
//!
//! A trip count that is no constant is a run-time extent of the region: a
//! sequence length, a cache length, a batch. A stage compiles once per
//! capacity class of each extent: the powers of two up to the extent's
//! bound, a call taking the least class at or above its value. An extent
//! pads to its class where it enters the operation only as trip counts and
//! address strides: every point past the value then writes nothing the
//! call's own points read, and the stage masks the padded stores.

use std::collections::{BTreeMap, BTreeSet};

use crate::schedule::{
    normal::{mentions, operands},
    read::{Ex, Read, X},
    tensor::Op,
};

/// The run-time trip counts of `ops`: domain trips and reduction trips that
/// are no constant.
pub fn extents(read: &Read, ops: &[Op]) -> BTreeSet<X> {
    let mut found = BTreeSet::new();
    for op in ops {
        for dim in &op.domain {
            if let Some(trip) = dim.trip
                && !matches!(read.node(trip), Ex::Const(_))
            {
                found.insert(trip);
            }
        }
        let mut stack = vec![op.value];
        let mut seen = BTreeSet::new();
        while let Some(at) = stack.pop() {
            if !seen.insert(at) {
                continue;
            }
            if let Ex::Reduce { looped, .. } = read.node(at)
                && let Some(trip) =
                    read.looped(*looped).and_then(|looped| looped.trip)
                && !matches!(read.node(trip), Ex::Const(_))
            {
                found.insert(trip);
            }
            stack.extend(operands(read.node(at)));
        }
    }
    found
}

/// The classes of an extent bounded by `bound`: powers of two, `bound`
/// itself last.
pub fn classes(bound: u64) -> Vec<u64> {
    let mut classes = Vec::new();
    let mut class = 1_u64;
    while class < bound {
        classes.push(class);
        class *= 2;
    }
    classes.push(bound.max(1));
    classes
}

/// The least class at or above `value`.
pub(crate) fn class_of(value: u64, classes: &[u64]) -> Option<u64> {
    classes.iter().copied().find(|&class| class >= value)
}

/// Whether `op` pads `extent` to a class: the extent enters its value and
/// predicate nowhere, its target only through the loop it bounds.
pub fn pads(read: &Read, op: &Op, extent: X) -> bool {
    let reads_extent = |value: X| {
        mentions(read, value, &|node| *node == read.node(extent).clone())
    };
    !reads_extent(op.value) && !reads_extent(op.when)
}

/// Per extent: the operations it bounds and how many of them pad.
pub fn report(read: &Read, ops: &[Op]) -> BTreeMap<String, (usize, usize)> {
    let mut rows = BTreeMap::new();
    for extent in extents(read, ops) {
        let bounded: Vec<&Op> = ops
            .iter()
            .filter(|op| op.domain.iter().any(|dim| dim.trip == Some(extent)))
            .collect();
        let padded = bounded.iter().filter(|op| pads(read, op, extent)).count();
        rows.insert(read.show(extent, 4), (bounded.len(), padded));
    }
    rows
}
