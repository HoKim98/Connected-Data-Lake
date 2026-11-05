//! Addresses as affine functions of loop counters over a base.
//!
//! Every address a lifted record forms is read as `constant + Σ c·term`,
//! where a term is the iteration counter of an enclosing loop or a value the
//! address treats as opaque. A value that carries the counter of its loop by
//! a constant step per iteration (an induction) contributes that counter; a
//! sum, a difference, a product or shift by a constant, and the widening of a
//! 32-bit index all keep the form affine. The base of an access is the value
//! term the index runs over: an argument, a loaded pointer, a call's answer,
//! a constant address of the image, or the stack.

use std::collections::BTreeMap;

use crate::consts::lift::access::DEPTH;
use crate::lift::ir::{Bank, Bin, Node, Region, STACK, Un, V};

/// One term of an affine form.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Term {
    /// The iteration counter of a loop, from zero.
    Counter(u32),
    /// A value the form treats as opaque.
    Value(V),
}

/// `constant + Σ coefficient·term`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Affine {
    pub(crate) constant: i64,
    pub(crate) terms: BTreeMap<Term, i64>,
}

impl Affine {
    pub(crate) fn constant(value: i64) -> Self {
        Self {
            constant: value,
            terms: BTreeMap::new(),
        }
    }

    pub(crate) fn term(term: Term) -> Self {
        Self {
            constant: 0,
            terms: BTreeMap::from([(term, 1)]),
        }
    }

    pub(crate) fn plus(mut self, other: &Self) -> Self {
        self.constant = self.constant.wrapping_add(other.constant);
        for (&term, &coefficient) in &other.terms {
            let entry = self.terms.entry(term).or_insert(0);
            *entry = entry.wrapping_add(coefficient);
        }
        self.terms.retain(|_, coefficient| *coefficient != 0);
        self
    }

    pub(crate) fn scaled(mut self, factor: i64) -> Self {
        self.constant = self.constant.wrapping_mul(factor);
        for coefficient in self.terms.values_mut() {
            *coefficient = coefficient.wrapping_mul(factor);
        }
        self.terms.retain(|_, coefficient| *coefficient != 0);
        self
    }

    pub(crate) fn minus(self, other: &Self) -> Self {
        self.plus(&other.clone().scaled(-1))
    }

    /// The coefficient of one loop's counter.
    pub(crate) fn stride(&self, looped: u32) -> i64 {
        self.terms.get(&Term::Counter(looped)).copied().unwrap_or(0)
    }

    /// The value terms, without the counters.
    pub(crate) fn values(&self) -> impl Iterator<Item = (V, i64)> + '_ {
        self.terms
            .iter()
            .filter_map(|(term, &coefficient)| match term {
                Term::Value(value) => Some((*value, coefficient)),
                Term::Counter(_) => None,
            })
    }

    pub(crate) fn is_constant(&self) -> bool {
        self.terms.is_empty()
    }
}

/// One loop's carried slot read as an induction: its value entering, and
/// the constant it advances by per iteration.
#[derive(Clone, Debug)]
pub(crate) struct Induction {
    pub(crate) init: V,
    pub(crate) step: i64,
}

/// The affine reading of every value of one region.
pub(crate) struct Evolution<'a> {
    pub(crate) region: &'a Region,
    /// The inductions of each loop, by carried slot.
    pub(crate) inductions: BTreeMap<(u32, u32), Induction>,
    /// Headers of carried slots no iteration changes, with the value they
    /// entered with.
    pub(crate) invariant: BTreeMap<V, V>,
    /// Every load result of the region.
    pub(crate) loaded: std::collections::BTreeSet<V>,
    memo: BTreeMap<V, Affine>,
}

impl<'a> Evolution<'a> {
    pub(crate) fn new(region: &'a Region) -> Self {
        let mut evolution = Self {
            region,
            inductions: BTreeMap::new(),
            invariant: BTreeMap::new(),
            loaded: std::collections::BTreeSet::new(),
            memo: BTreeMap::new(),
        };
        region.walk(|statement, _| {
            if let crate::lift::ir::Kind::Load { result, .. } = statement.kind {
                evolution.loaded.insert(result);
            }
        });
        // A slot whose every next value and every leaving value is its own
        // header holds the value it entered with.
        let mut changed = true;
        while changed {
            changed = false;
            for looped in region.loops() {
                for (slot, &header) in looped.headers.iter().enumerate() {
                    if evolution.invariant.contains_key(&header) {
                        continue;
                    }
                    let resolve = |mut value: V| {
                        for _ in 0..64 {
                            match evolution.invariant.get(&value) {
                                Some(&next) => value = next,
                                None => break,
                            }
                        }
                        value
                    };
                    let init = resolve(looped.inits[slot]);
                    let same = |value: V| {
                        let value = resolve(value);
                        value == header || value == init
                    };
                    if same(looped.nexts[slot])
                        && looped
                            .exits
                            .iter()
                            .all(|exit| same(exit.values[slot]))
                    {
                        let init = evolution
                            .invariant
                            .get(&looped.inits[slot])
                            .copied()
                            .unwrap_or(looped.inits[slot]);
                        evolution.invariant.insert(header, init);
                        // The loop leaves the slot as it entered.
                        evolution.invariant.insert(looped.leaves[slot], init);
                        changed = true;
                    }
                }
            }
        }
        for looped in region.loops() {
            for (slot, (&header, &next)) in
                looped.headers.iter().zip(&looped.nexts).enumerate()
            {
                let local = evolution.local(next, DEPTH);
                let Some(local) = local else { continue };
                if local.terms.get(&Term::Value(header)) != Some(&1) {
                    continue;
                }
                let mut step = local.clone();
                step.terms.remove(&Term::Value(header));
                if step.is_constant() && step.constant != 0 {
                    evolution.inductions.insert(
                        (looped.id, slot as u32),
                        Induction {
                            init: looped.inits[slot],
                            step: step.constant,
                        },
                    );
                }
            }
        }
        evolution
    }

    /// The affine form of `value` with every atom kept as a value term.
    pub(crate) fn local(&self, value: V, depth: u32) -> Option<Affine> {
        let region = self.region;
        if depth == 0 {
            return Some(Affine::term(Term::Value(value)));
        }
        Some(match region.node(value) {
            Node::Const(constant) => Affine::constant(constant as u64 as i64),
            Node::Bin(Bin::Add64 | Bin::Add32, left, right) => self
                .local(left, depth - 1)?
                .plus(&self.local(right, depth - 1)?),
            Node::Bin(Bin::Sub64 | Bin::Sub32, left, right) => self
                .local(left, depth - 1)?
                .minus(&self.local(right, depth - 1)?),
            Node::Bin(Bin::Mul64 | Bin::Mul32, left, right) => {
                let (a, b) = (
                    self.local(left, depth - 1)?,
                    self.local(right, depth - 1)?,
                );
                if b.is_constant() {
                    a.scaled(b.constant)
                } else if a.is_constant() {
                    b.scaled(a.constant)
                } else {
                    Affine::term(Term::Value(value))
                }
            }
            Node::Bin(Bin::Shl64 | Bin::Shl32, left, right) => {
                match region.node(right) {
                    Node::Const(shift) if shift < 62 => {
                        self.local(left, depth - 1)?.scaled(1 << shift)
                    }
                    _ => Affine::term(Term::Value(value)),
                }
            }
            Node::Un(Un::Zext32 | Un::Sext32, inner) => {
                self.local(inner, depth - 1)?
            }
            Node::Madd {
                left,
                right,
                addend,
                ..
            } => {
                let (a, b) = (
                    self.local(left, depth - 1)?,
                    self.local(right, depth - 1)?,
                );
                let product = if b.is_constant() {
                    a.scaled(b.constant)
                } else if a.is_constant() {
                    b.scaled(a.constant)
                } else {
                    return Some(Affine::term(Term::Value(value)));
                };
                product.plus(&self.local(addend, depth - 1)?)
            }
            _ => Affine::term(Term::Value(value)),
        })
    }

    /// The affine form of `value` over loop counters: every induction's
    /// header read as its entering value plus its step per iteration.
    pub(crate) fn evolve(&mut self, value: V) -> Affine {
        if let Some(known) = self.memo.get(&value) {
            return known.clone();
        }
        let local = self
            .local(value, DEPTH)
            .unwrap_or_else(|| Affine::term(Term::Value(value)));
        let mut answer = Affine::constant(local.constant);
        for (&term, &coefficient) in &local.terms {
            let expanded = match term {
                Term::Value(atom) if self.invariant.contains_key(&atom) => {
                    self.evolve(self.invariant[&atom])
                }
                Term::Value(atom) => match self.region.node(atom) {
                    Node::Header(looped, slot) => {
                        match self.inductions.get(&(looped, slot)).cloned() {
                            Some(induction) => {
                                self.evolve(induction.init).plus(&Affine {
                                    constant: 0,
                                    terms: BTreeMap::from([(
                                        Term::Counter(looped),
                                        induction.step,
                                    )]),
                                })
                            }
                            None => Affine::term(term),
                        }
                    }
                    _ => Affine::term(term),
                },
                Term::Counter(_) => Affine::term(term),
            };
            answer = answer.plus(&expanded.scaled(coefficient));
        }
        self.memo.insert(value, answer.clone());
        answer
    }
}

/// Where the bytes one access reaches live.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Base {
    /// A register as the record was entered.
    Argument(Bank, u8),
    /// The record's own stack.
    Stack,
    /// A constant address of the image.
    Image(u64),
    /// A pointer the record loaded.
    Loaded(V),
    /// A pointer a call answered.
    Returned(V),
    /// A pointer a loop carried without a constant step.
    Carried(V),
    /// A pointer no simpler origin names.
    Computed(V),
}

/// The base and the index of one address.
#[derive(Clone, Debug)]
pub(crate) struct Decomposed {
    pub(crate) base: Base,
    /// Everything of the address beside the base.
    pub(crate) index: Affine,
}

/// Reads one address as a base and an affine index over counters and
/// values. The base is the value term of coefficient one that names memory
/// the record reaches; a constant address with no value term is an image
/// address.
pub(crate) fn decompose(
    evolution: &mut Evolution<'_>,
    address: V,
) -> Decomposed {
    let form = evolution.evolve(address);
    let region = evolution.region;
    let mut candidates: Vec<V> = form
        .values()
        .filter(|&(_, coefficient)| coefficient == 1)
        .map(|(value, _)| value)
        .collect();
    // A stack-relative address names the stack whatever else it adds.
    candidates.sort_by_key(|&value| match region.node(value) {
        Node::Entry(Bank::Int, STACK) => 0,
        Node::Entry(..) => 1,
        Node::Result(..) => 2,
        _ => 3,
    });
    let Some(&chosen) = candidates.first() else {
        return Decomposed {
            base: Base::Image(form.constant as u64),
            index: Affine {
                constant: 0,
                terms: form.terms,
            },
        };
    };
    let mut index = form.clone();
    index.terms.remove(&Term::Value(chosen));
    let base = match region.node(chosen) {
        Node::Entry(Bank::Int, STACK) => Base::Stack,
        Node::Entry(bank, register) => Base::Argument(bank, register),
        Node::Result(..) if evolution.loaded.contains(&chosen) => {
            Base::Loaded(chosen)
        }
        Node::Result(..) => Base::Returned(chosen),
        Node::Header(..) => Base::Carried(chosen),
        _ => Base::Computed(chosen),
    };
    Decomposed { base, index }
}
