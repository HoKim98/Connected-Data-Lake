//! What each lifted record does to the world, summarized bottom-up.
//!
//! A record that reads and writes nothing beyond its own frame is
//! [`Effect::Elemental`]: a pure function of its argument registers, which a
//! caller composes as an expression. One that reads memory but writes none
//! outside its frame is [`Effect::Reads`]. One that writes memory is
//! [`Effect::Writes`], and one whose closure reaches the host is
//! [`Effect::Host`]. Rust's global allocator entry points, which every Rust
//! guest links by those names as a language ABI, are [`Effect::Allocates`]
//! and [`Effect::Frees`]: a fresh block is an origin of its own.

use std::collections::BTreeMap;

use crate::lift::{
    access::{Base, Evolution, decompose},
    ir::{Callee, Kind, Region},
};

/// What one record does beyond computing its answer.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Effect {
    Elemental,
    Reads,
    Writes,
    Allocates,
    Frees,
    Host,
}

/// One allocator entry point of the Rust language ABI, with its argument
/// registers in order: `alloc(size, align)`, `alloc_zeroed(size, align)`,
/// `realloc(pointer, size, align, new_size)` and `dealloc(pointer, size,
/// align)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Allocator {
    Alloc,
    AllocZeroed,
    Realloc,
    Dealloc,
}

/// The allocator entry point a record name spells, by the Rust language ABI
/// every Rust guest links: the plain symbol, or its v0 mangling inside the
/// `__rustc` crate (`_RNvCs<disambiguator>_7___rustc<length>_<name>`).
pub(crate) fn allocator(name: &str) -> Option<Allocator> {
    let name = match name.strip_prefix("_RNvCs") {
        Some(path) => {
            let named = path.split_once("_7___rustc")?.1;
            named
                .trim_start_matches(|digit: char| digit.is_ascii_digit())
                .strip_prefix('_')?
        }
        None => name,
    };
    Some(match name {
        "__rust_alloc" => Allocator::Alloc,
        "__rust_alloc_zeroed" => Allocator::AllocZeroed,
        "__rust_realloc" => Allocator::Realloc,
        "__rust_dealloc" => Allocator::Dealloc,
        _ => return None,
    })
}

/// Whether an access stays in the record's own frame: below the stack
/// pointer it entered with.
fn own_frame(evolution: &mut Evolution<'_>, address: u32) -> bool {
    let decomposed = decompose(evolution, address);
    decomposed.base == Base::Stack
        && decomposed.index.terms.is_empty()
        && decomposed.index.constant < 0
}

/// The effect of every record, callees first, recursion settled by
/// iterating to a fixed point from the least effect.
pub(crate) fn effects(
    regions: &BTreeMap<u32, Region>,
    names: &dyn Fn(u32) -> Option<String>,
) -> BTreeMap<u32, Effect> {
    let mut own: BTreeMap<u32, Effect> = BTreeMap::new();
    let mut calls: BTreeMap<u32, Vec<Option<u32>>> = BTreeMap::new();
    for (&record, region) in regions {
        if let Some(name) = names(record) {
            match allocator(&name) {
                Some(Allocator::Dealloc) => {
                    own.insert(record, Effect::Frees);
                    continue;
                }
                Some(_) => {
                    own.insert(record, Effect::Allocates);
                    continue;
                }
                None => {}
            }
        }
        let mut evolution = Evolution::new(region);
        let mut effect = Effect::Elemental;
        let mut callees = Vec::new();
        let raise = |effect: &mut Effect, to: Effect| {
            if to > *effect {
                *effect = to
            }
        };
        let mut statements = Vec::new();
        region.walk_unguarded(|statement, _| {
            statements.push(statement.kind.clone())
        });
        for kind in statements {
            match kind {
                Kind::Load { address, .. }
                    if !own_frame(&mut evolution, address) =>
                {
                    raise(&mut effect, Effect::Reads)
                }
                Kind::Compare { .. } => raise(&mut effect, Effect::Reads),
                Kind::Store { address, .. }
                    if !own_frame(&mut evolution, address) =>
                {
                    raise(&mut effect, Effect::Writes)
                }
                Kind::Copy { .. }
                | Kind::Move { .. }
                | Kind::Fill { .. }
                | Kind::Atomic { .. } => raise(&mut effect, Effect::Writes),
                Kind::Host { .. } | Kind::Opaque { .. } => {
                    raise(&mut effect, Effect::Host)
                }
                Kind::Call {
                    callee: Callee::Record(callee),
                    ..
                } => callees.push(Some(callee)),
                Kind::Call {
                    callee: Callee::Address(_),
                    ..
                } => callees.push(None),
                _ => {}
            }
        }
        own.insert(record, effect);
        calls.insert(record, callees);
    }
    let mut effect = own.clone();
    let mut changed = true;
    while changed {
        changed = false;
        for (&record, callees) in &calls {
            let mut held = effect[&record];
            for callee in callees {
                let reached = match callee {
                    Some(callee) => match effect.get(callee) {
                        Some(Effect::Allocates | Effect::Frees) => {
                            Effect::Writes
                        }
                        Some(&other) => other,
                        None => Effect::Host,
                    },
                    None => Effect::Host,
                };
                if reached > held {
                    held = reached;
                }
            }
            if held != effect[&record] {
                effect.insert(record, held);
                changed = true;
            }
        }
    }
    effect
}
