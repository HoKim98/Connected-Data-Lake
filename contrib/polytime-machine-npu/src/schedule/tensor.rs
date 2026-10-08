//! Tensor operations of one read record.
//!
//! Every store inside a loop nest is one operation over the nest's domain:
//! the loops around it, outer first, with their trip counts; the stored
//! element at an address affine in the loop counters over an invariant
//! base; the stored value as an expression. Loads inside the value read
//! their own affine accesses, or indirect ones where an address reads a
//! loaded value. A value holding a sum of products of two loaded operands
//! over one reduction loop is a sum of products; a value holding another fold
//! is a reduction; a value with an indirect load is a gather, a store at an
//! indirect address a scatter; every other value is a map. Copies and fills
//! of memory are transfers.

use std::collections::{BTreeMap, BTreeSet};

use crate::lift::ir::{Bin, Element, Mem, Un};

use crate::schedule::{
    normal::{make, mentions, operands},
    read::{Action, Combiner, Ex, Read, X},
};

/// An address affine in loop counters: `base + offset + Σ stride·counter`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Affine {
    /// The part no loop counter reads; `None` where the address is constant.
    pub base: Option<X>,
    pub offset: i64,
    /// Byte stride per loop counter.
    pub strides: BTreeMap<u32, i64>,
}

/// One memory access of an operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    pub mem: Mem,
    /// `None` where the address reads a loaded value or a counter
    /// non-linearly.
    pub affine: Option<Affine>,
    /// The address expression.
    pub address: X,
}

/// The element type a loaded value takes inside an expression.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scalar {
    /// A 16-bit load widened into the high half of an FP32 word.
    Bf16,
    /// A 32-bit load read as an FP32 word.
    F32,
    /// Any other value.
    Other,
}

/// One factor of a sum of products: a loaded operand and its type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Factor {
    pub access: Access,
    pub scalar: Scalar,
}

/// A sum of products over one reduction loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Products {
    /// The reduction node inside the operation's value.
    pub reduce: X,
    /// The loop it reduces.
    pub looped: u32,
    pub init: X,
    pub left: Factor,
    pub right: Factor,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Class {
    Products(Products),
    /// A fold other than a sum of two loaded factors.
    Reduction,
    /// A load reads an address that reads a loaded value.
    Gather,
    /// The store's own address reads a loaded value.
    Scatter,
    Map,
}

/// One loop of a domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Dim {
    pub looped: u32,
    /// Iterations: a constant, or an expression of the record's inputs.
    pub trip: Option<X>,
}

/// One tensor operation.
#[derive(Clone, Debug)]
pub struct Op {
    pub record: u32,
    /// Program index of the store.
    pub at: u32,
    pub domain: Vec<Dim>,
    /// The store's predicate.
    pub when: X,
    pub target: Access,
    pub value: X,
    pub loads: Vec<Access>,
    pub class: Class,
}

/// One copy or fill of memory.
#[derive(Clone, Debug)]
pub struct Transfer {
    pub record: u32,
    pub at: u32,
    pub domain: Vec<Dim>,
    pub destination: X,
    /// `None` for a fill.
    pub source: Option<X>,
    pub bytes: X,
}

fn signed(value: u128, wide: bool) -> i64 {
    if wide {
        value as u64 as i64
    } else {
        value as u32 as i32 as i64
    }
}

/// `value` as an affine form over loop counters, or `None` where a counter
/// enters it non-linearly.
pub fn affine(read: &mut Read, value: X) -> Option<Affine> {
    let counters = |read: &Read, value: X| {
        mentions(read, value, &|node| matches!(node, Ex::Counter(_)))
    };
    if !counters(read, value) {
        if let Ex::Const(constant) = *read.node(value) {
            return Some(Affine {
                base: None,
                offset: signed(constant, true),
                strides: BTreeMap::new(),
            });
        }
        return Some(Affine {
            base: Some(value),
            offset: 0,
            strides: BTreeMap::new(),
        });
    }
    let combine =
        |read: &mut Read, a: Affine, b: Affine, sign: i64| -> Affine {
            let mut strides = a.strides;
            for (looped, stride) in b.strides {
                *strides.entry(looped).or_default() += sign * stride;
            }
            strides.retain(|_, stride| *stride != 0);
            let base = match (a.base, b.base) {
                (Some(x), Some(y)) => {
                    let op = if sign > 0 { Bin::Add64 } else { Bin::Sub64 };
                    Some(make(read, Ex::Bin(op, x, y)))
                }
                (Some(x), None) => Some(x),
                (None, Some(y)) if sign > 0 => Some(y),
                (None, Some(y)) => {
                    let zero = read.intern(Ex::Const(0));
                    Some(make(read, Ex::Bin(Bin::Sub64, zero, y)))
                }
                (None, None) => None,
            };
            Affine {
                base,
                offset: a.offset + sign * b.offset,
                strides,
            }
        };
    match read.node(value).clone() {
        Ex::Counter(looped) => Some(Affine {
            base: None,
            offset: 0,
            strides: BTreeMap::from([(looped, 1)]),
        }),
        Ex::Un(Un::Zext32, a) => affine(read, a),
        Ex::Bin(Bin::Add32 | Bin::Add64, a, b) => {
            let (a, b) = (affine(read, a)?, affine(read, b)?);
            Some(combine(read, a, b, 1))
        }
        Ex::Bin(Bin::Sub32 | Bin::Sub64, a, b) => {
            let (a, b) = (affine(read, a)?, affine(read, b)?);
            Some(combine(read, a, b, -1))
        }
        // `x | c` of an `x` whose low bits are clear past `c` adds `c`.
        Ex::Bin(Bin::Or32 | Bin::Or64, a, b) => {
            let (inner, constant) =
                match (read.node(a).clone(), read.node(b).clone()) {
                    (_, Ex::Const(constant)) => (a, constant),
                    (Ex::Const(constant), _) => (b, constant),
                    _ => return None,
                };
            let inner = affine(read, inner)?;
            if inner.base.is_some() {
                return None;
            }
            let low = inner
                .strides
                .values()
                .chain([&inner.offset])
                .filter(|value| **value != 0)
                .map(|value| value.trailing_zeros())
                .min()
                .unwrap_or(64);
            if (constant as u64) >> low.min(63) != 0 {
                return None;
            }
            Some(Affine {
                base: None,
                offset: inner.offset + constant as i64,
                strides: inner.strides,
            })
        }
        Ex::Bin(
            op @ (Bin::Mul32 | Bin::Mul64 | Bin::Shl32 | Bin::Shl64),
            a,
            b,
        ) => {
            let (scaled, factor) =
                match (read.node(a).clone(), read.node(b).clone()) {
                    (_, Ex::Const(constant)) => (a, constant),
                    (Ex::Const(constant), _)
                        if matches!(op, Bin::Mul32 | Bin::Mul64) =>
                    {
                        (b, constant)
                    }
                    _ => return None,
                };
            let factor = match op {
                Bin::Shl32 | Bin::Shl64 => {
                    1_i64.checked_shl(u32::try_from(factor).ok()?)?
                }
                _ => signed(factor, matches!(op, Bin::Mul64)),
            };
            let inner = affine(read, scaled)?;
            let base = match inner.base {
                Some(base) => {
                    let factor = read.intern(Ex::Const(factor as u64 as u128));
                    Some(make(read, Ex::Bin(Bin::Mul64, base, factor)))
                }
                None => None,
            };
            Some(Affine {
                base,
                offset: inner.offset * factor,
                strides: inner
                    .strides
                    .into_iter()
                    .map(|(looped, stride)| (looped, stride * factor))
                    .collect(),
            })
        }
        _ => None,
    }
}

/// Every load inside `value`, reductions' insides included.
fn loads(read: &Read, value: X) -> Vec<(Mem, X)> {
    let mut found = Vec::new();
    let mut stack = vec![value];
    let mut seen = BTreeSet::new();
    while let Some(at) = stack.pop() {
        if !seen.insert(at) {
            continue;
        }
        let node = read.node(at);
        if let Ex::Load(mem, address) = node {
            found.push((*mem, *address));
        }
        stack.extend(operands(node));
    }
    found
}

fn access(read: &mut Read, mem: Mem, address: X) -> Access {
    let affine = affine(read, address);
    Access {
        mem,
        affine,
        address,
    }
}

/// Whether an address reads a loaded value through a loop counter.
fn indirect(read: &Read, address: X) -> bool {
    let mut stack = vec![address];
    let mut seen = BTreeSet::new();
    while let Some(at) = stack.pop() {
        if !seen.insert(at) {
            continue;
        }
        let node = read.node(at);
        if let Ex::Load(_, inner) = node
            && mentions(read, *inner, &|node| matches!(node, Ex::Counter(_)))
        {
            return true;
        }
        if !matches!(node, Ex::Load(..)) {
            stack.extend(operands(node));
        }
    }
    false
}

/// The loaded operand under one factor of a product and its type.
fn factor(read: &mut Read, value: X) -> Option<Factor> {
    match read.node(value).clone() {
        Ex::Un(Un::Zext32, inner) => factor(read, inner),
        // A BF16 element: a 16-bit load shifted into the high half.
        Ex::Bin(Bin::Shl32 | Bin::Shl64, inner, shift)
            if matches!(read.node(shift), Ex::Const(16)) =>
        {
            let inner = match read.node(inner).clone() {
                Ex::Un(Un::Zext16 | Un::Zext32, x) => x,
                _ => inner,
            };
            match read.node(inner).clone() {
                Ex::Load(mem, address) if mem.bytes == 2 => Some(Factor {
                    access: access(read, mem, address),
                    scalar: Scalar::Bf16,
                }),
                _ => None,
            }
        }
        Ex::Load(mem, address) if mem.bytes == 4 => Some(Factor {
            access: access(read, mem, address),
            scalar: Scalar::F32,
        }),
        _ => None,
    }
}

/// The sum of products of `value` over one loop, where it holds one.
fn products(read: &mut Read, value: X) -> Option<Products> {
    let mut stack = vec![value];
    let mut seen = BTreeSet::new();
    while let Some(at) = stack.pop() {
        if !seen.insert(at) {
            continue;
        }
        let node = read.node(at).clone();
        if let Ex::Reduce {
            looped,
            combiner: Combiner::Op(Bin::FAdd32),
            init,
            value: product,
        } = node
            && let Ex::Bin(Bin::FMul32, a, b) = *read.node(product)
            && let (Some(left), Some(right)) =
                (factor(read, a), factor(read, b))
        {
            let reads =
                |factor: &Factor| {
                    factor.access.affine.as_ref().is_some_and(|affine| {
                        affine.strides.contains_key(&looped)
                    })
                };
            if reads(&left) && reads(&right) {
                return Some(Products {
                    reduce: at,
                    looped,
                    init,
                    left,
                    right,
                });
            }
        }
        stack.extend(operands(&node));
    }
    None
}

fn domain(read: &Read, scope: &[u32]) -> Vec<Dim> {
    scope
        .iter()
        .map(|&looped| Dim {
            looped,
            trip: read.looped(looped).and_then(|read| read.trip),
        })
        .collect()
}

/// Every operation and transfer of `read`.
pub fn ops(read: &mut Read) -> (Vec<Op>, Vec<Transfer>) {
    let (mut ops, mut transfers) = (Vec::new(), Vec::new());
    let actions = read.actions.clone();
    for action in actions {
        match action.action {
            Action::Store {
                mem,
                address,
                value,
            } => {
                if matches!(read.node(action.when), Ex::Const(0)) {
                    continue;
                }
                // Outside every loop, a store is an operation where its value
                // computes on floats or folds; the others keep records' own
                // words (lengths, pointers, capacities).
                if action.scope.is_empty()
                    && !mentions(read, value, &|node| {
                        matches!(
                            node,
                            Ex::Reduce { .. }
                                | Ex::Bin(
                                    Bin::FAdd32
                                        | Bin::FAdd64
                                        | Bin::FSub32
                                        | Bin::FSub64
                                        | Bin::FMul32
                                        | Bin::FMul64
                                        | Bin::FDiv32
                                        | Bin::FDiv64
                                        | Bin::FMax32
                                        | Bin::FMin32,
                                    ..
                                )
                                | Ex::Un(
                                    Un::FSqrt32
                                        | Un::FSqrt64
                                        | Un::FExp32
                                        | Un::Elementary(_)
                                        | Un::F32FromF64
                                        | Un::F64FromF32,
                                    _
                                )
                        )
                    })
                {
                    continue;
                }
                let target = access(read, mem, address);
                let loaded = loads(read, value);
                let loads: Vec<Access> = loaded
                    .into_iter()
                    .map(|(mem, address)| access(read, mem, address))
                    .collect();
                let class = if indirect(read, address)
                    || (target.affine.is_none()
                        && mentions(read, address, &|node| {
                            matches!(node, Ex::Load(..))
                        })) {
                    Class::Scatter
                } else if loads.iter().any(|load| indirect(read, load.address))
                {
                    Class::Gather
                } else if let Some(products) = products(read, value) {
                    Class::Products(products)
                } else if mentions(read, value, &|node| {
                    matches!(node, Ex::Reduce { .. })
                }) {
                    Class::Reduction
                } else {
                    Class::Map
                };
                ops.push(Op {
                    record: read.record,
                    at: action.at,
                    domain: domain(read, &action.scope),
                    when: action.when,
                    target,
                    value,
                    loads,
                    class,
                });
            }
            Action::Copy {
                destination,
                source,
                bytes,
                ..
            } => transfers.push(Transfer {
                record: read.record,
                at: action.at,
                domain: domain(read, &action.scope),
                destination,
                source: Some(source),
                bytes,
            }),
            Action::Fill {
                destination, bytes, ..
            } => transfers.push(Transfer {
                record: read.record,
                at: action.at,
                domain: domain(read, &action.scope),
                destination,
                source: None,
                bytes,
            }),
            _ => {}
        }
    }
    (ops, transfers)
}

impl Class {
    pub fn name(&self) -> &'static str {
        match self {
            Class::Products(_) => "products",
            Class::Reduction => "reduction",
            Class::Gather => "gather",
            Class::Scatter => "scatter",
            Class::Map => "map",
        }
    }
}

/// Whether `element` is a float load.
pub fn float(mem: Mem) -> bool {
    mem.element == Element::Float
}
