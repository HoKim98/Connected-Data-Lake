//! Residency of a region's buffers.
//!
//! A buffer every operation of the region only reads, reached through the
//! region's inputs, is a constant: it moves to device memory once and stays.
//! A buffer an operation writes is resident between the call that writes it
//! and the calls that read it. Donation: where an operation copies one
//! buffer into another element for element (its value is the loaded element
//! itself on every input of its element width, by exhaustive evaluation)
//! and a later operation of the same record stores rows into the copy at a
//! position it loads, the copy can update the source in place once the
//! source is dead after the call: a cache copy becomes a row scatter.

use std::collections::{BTreeMap, BTreeSet};

use crate::lift::ir::Mem;

use crate::schedule::{
    eval::{Block, Evaluation, Symbol},
    normal::operands,
    read::{Ex, Read, X},
    tensor::{Affine, Class, Op},
};

/// The pointer term of an access base: its one unscaled non-constant term.
pub fn pointer(read: &Read, affine: &Affine) -> Option<X> {
    let base = affine.base?;
    let mut terms = Vec::new();
    fn collect(read: &Read, value: X, factor: i64, found: &mut Vec<(X, i64)>) {
        match read.node(value).clone() {
            Ex::Un(crate::lift::ir::Un::Zext32, inner) => {
                collect(read, inner, factor, found)
            }
            Ex::Bin(
                crate::lift::ir::Bin::Add64 | crate::lift::ir::Bin::Add32,
                a,
                b,
            ) => {
                collect(read, a, factor, found);
                collect(read, b, factor, found);
            }
            Ex::Bin(
                crate::lift::ir::Bin::Mul64
                | crate::lift::ir::Bin::Mul32
                | crate::lift::ir::Bin::Shl64
                | crate::lift::ir::Bin::Shl32,
                ..,
            ) => found.push((value, 0)),
            Ex::Const(_) => {}
            _ => found.push((value, factor)),
        }
    }
    collect(read, base, 1, &mut terms);
    let unscaled: Vec<X> = terms
        .iter()
        .filter(|(_, factor)| *factor == 1)
        .map(|(term, _)| *term)
        .collect();
    match unscaled.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

/// One copy whose target a later operation updates at loaded positions.
#[derive(Clone, Debug)]
pub(crate) struct Donation {
    pub copy: u32,
    pub update: u32,
    pub source: X,
    pub target: X,
}

/// Whether `op` stores the element its one load reads, for every value of
/// that element's width (NaN payloads quieted as the conversion does):
/// exhaustive over 16-bit elements.
pub fn copies(read: &Read, op: &Op) -> Option<(X, Mem)> {
    if !matches!(op.class, Class::Map) || op.loads.len() != 1 {
        return None;
    }
    let load = op.loads[0].clone();
    if load.mem.bytes != op.target.mem.bytes || load.mem.bytes > 2 {
        return None;
    }
    let node = read
        .nodes
        .iter()
        .position(|node| *node == Ex::Load(load.mem, load.address))?
        as X;
    let width = 8 * u32::from(load.mem.bytes);
    let mut quiet = 0_u64;
    for value in 0..(1_u64 << width) {
        let bound = BTreeMap::from([(Symbol::Value(node), u128::from(value))]);
        let mut evaluation = Evaluation::new(read, &bound, None);
        let answer = evaluation.value(op.value, &Block::default()).ok()? as u64
            & ((1 << width) - 1);
        if answer != value {
            // A 16-bit float NaN quieted: the quiet bit set, the rest kept.
            let exponent = (value >> 7) & 0xff;
            if width == 16
                && exponent == 0xff
                && value & 0x7f != 0
                && answer == value | 0x40
            {
                quiet += 1;
                continue;
            }
            return None;
        }
    }
    let _ = quiet;
    Some((load.address, load.mem))
}

/// The donations of one record's operations.
pub(crate) fn donations(read: &Read, ops: &[Op]) -> Vec<Donation> {
    let mut found = Vec::new();
    for (index, copy) in ops.iter().enumerate() {
        let Some((source_address, _)) = copies(read, copy) else {
            continue;
        };
        let Some(target_affine) = copy.target.affine.as_ref() else {
            continue;
        };
        let Some(target) = pointer(read, target_affine) else {
            continue;
        };
        let source = read_pointer(read, source_address);
        let Some(source) = source else { continue };
        for update in &ops[index + 1..] {
            let writes_target = update
                .target
                .affine
                .as_ref()
                .and_then(|affine| pointer(read, affine))
                == Some(target)
                || (update.target.affine.is_none()
                    && crate::schedule::normal::mentions(
                        read,
                        update.target.address,
                        &|node| *node == read.node(target).clone(),
                    ));
            if !writes_target {
                continue;
            }
            // The update's position reads a loaded value: a row picked at run
            // time.
            let positioned = matches!(update.class, Class::Scatter)
                || crate::schedule::normal::mentions(
                    read,
                    update.target.address,
                    &|node| matches!(node, Ex::Load(..)),
                );
            if positioned {
                found.push(Donation {
                    copy: copy.at,
                    update: update.at,
                    source,
                    target,
                });
                break;
            }
        }
    }
    found
}

fn read_pointer(read: &Read, address: X) -> Option<X> {
    let mut read_copy = read.clone();
    let affine = crate::schedule::tensor::affine(&mut read_copy, address)?;
    pointer(&read_copy, &affine)
}

/// Pointers of buffers the region's operations only read.
pub fn constants(read: &Read, ops: &[Op]) -> BTreeSet<X> {
    let mut read_from = BTreeSet::new();
    let mut written = BTreeSet::new();
    for op in ops {
        if let Some(affine) = op.target.affine.as_ref()
            && let Some(pointer) = pointer(read, affine)
        {
            written.insert(pointer);
        }
        for load in &op.loads {
            if let Some(affine) = load.affine.as_ref()
                && let Some(pointer) = pointer(read, affine)
            {
                read_from.insert(pointer);
            }
        }
    }
    let _ = operands;
    read_from.difference(&written).copied().collect()
}
