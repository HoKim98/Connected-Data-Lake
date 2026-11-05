//! Running one tensor operation over a guest memory block.
//!
//! An operation evaluates on its own when every leaf of its value, target
//! address, predicate and trip counts is a constant, a loop counter of its
//! domain or of a reduction inside it, a load, or a symbol the caller binds:
//! a register as the record was entered, or a value a call answered
//! ([`Symbol`]). Every node answers the bits the PolyASM machines answer
//! (`crate::lift::eval`); a reduction folds its loop in counter order. A
//! sum of products comes from the caller where it names one ([`Sums`]): the
//! order a device lowering accumulates in.

use std::collections::{BTreeMap, BTreeSet};

use crate::lift::{eval, ir::Mem};

pub use crate::consts::schedule::eval::MAX_POINTS;
use crate::schedule::{
    normal::operands,
    read::{Combiner, Ex, Read, X},
    tensor::Op,
};

/// A leaf the caller binds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Symbol {
    /// A register as the record was entered: bank file slot.
    Entry(crate::lift::ir::Bank, u8),
    /// The value a call or a step at this program index answered.
    Answered(u32),
    /// A node whose value the caller provides: a buffer the memory plan
    /// places in place of the address the record computes.
    Value(X),
}

/// Guest memory: bytes at guest addresses `[base, base + bytes.len())`.
#[derive(Clone, Debug, Default)]
pub struct Block {
    pub base: u64,
    pub bytes: Vec<u8>,
}

impl Block {
    pub fn read(&self, at: u64, into: &mut [u8]) -> Result<(), String> {
        let start = at
            .checked_sub(self.base)
            .ok_or_else(|| format!("read below the block at {at:#x}"))?
            as usize;
        let slice = self
            .bytes
            .get(start..start + into.len())
            .ok_or_else(|| format!("read past the block at {at:#x}"))?;
        into.copy_from_slice(slice);
        Ok(())
    }

    pub fn write(&mut self, at: u64, bytes: &[u8]) -> Result<(), String> {
        let start = at
            .checked_sub(self.base)
            .ok_or_else(|| format!("write below the block at {at:#x}"))?
            as usize;
        let slice = self
            .bytes
            .get_mut(start..start + bytes.len())
            .ok_or_else(|| format!("write past the block at {at:#x}"))?;
        slice.copy_from_slice(bytes);
        Ok(())
    }
}

/// The value the reduction of a sum of products answers at one point of the
/// domain, given the counter values: `Some` replaces the counter-order fold.
pub type Sums<'a> = dyn Fn(X, &BTreeMap<u32, u64>, &Block) -> Option<u128> + 'a;

/// The symbols an expression reads, or `Err` naming a leaf no caller binds;
/// `pinned` nodes are symbols themselves.
pub fn symbols(
    read: &Read,
    roots: &[X],
    pinned: &BTreeSet<X>,
) -> Result<BTreeSet<Symbol>, String> {
    let mut found = BTreeSet::new();
    let mut stack = roots.to_vec();
    let mut seen = BTreeSet::new();
    while let Some(at) = stack.pop() {
        if !seen.insert(at) {
            continue;
        }
        if pinned.contains(&at) {
            found.insert(Symbol::Value(at));
            continue;
        }
        match read.node(at) {
            Ex::Entry(bank, register) => {
                found.insert(Symbol::Entry(*bank, *register));
            }
            Ex::Opaque(at) if *at != u32::MAX => {
                found.insert(Symbol::Answered(*at));
            }
            Ex::Fresh(at) => {
                found.insert(Symbol::Answered(*at));
            }
            Ex::Opaque(_) => {
                return Err(String::from("a value no path defines"));
            }
            Ex::Carried(looped, quantity) | Ex::Left(looped, quantity) => {
                return Err(format!("quantity {quantity} of loop {looped}"));
            }
            Ex::Which(looped) => {
                return Err(format!("the exit of loop {looped}"));
            }
            Ex::Call { record, .. } => {
                return Err(format!("a call of record {record}"));
            }
            node => stack.extend(operands(node)),
        }
    }
    Ok(found)
}

/// The leaves of `op` every evaluation binds, or why it reads another.
pub fn op_symbols(
    read: &Read,
    op: &Op,
    pinned: &BTreeSet<X>,
) -> Result<BTreeSet<Symbol>, String> {
    let mut roots = vec![op.value, op.when, op.target.address];
    roots.extend(op.domain.iter().filter_map(|dim| dim.trip));
    if op.domain.iter().any(|dim| dim.trip.is_none()) {
        return Err(String::from("a loop of no counted trip"));
    }
    // Trips of every reduction inside.
    let mut stack = vec![op.value];
    let mut seen = BTreeSet::new();
    while let Some(at) = stack.pop() {
        if !seen.insert(at) {
            continue;
        }
        if let Ex::Reduce { looped, .. } = read.node(at) {
            match read.looped(*looped).and_then(|looped| looped.trip) {
                Some(trip) => roots.push(trip),
                None => {
                    return Err(format!(
                        "reduction loop {looped} of no counted trip"
                    ));
                }
            }
        }
        stack.extend(operands(read.node(at)));
    }
    symbols(read, &roots, pinned)
}

/// One evaluation: counter values, bound symbols, memory and a memo per
/// counter environment.
pub struct Evaluation<'a> {
    pub read: &'a Read,
    pub bound: &'a BTreeMap<Symbol, u128>,
    pub sums: Option<&'a Sums<'a>>,
    counters: BTreeMap<u32, u64>,
    /// Loops whose counters each node reads.
    deps: BTreeMap<X, BTreeSet<u32>>,
    memo: BTreeMap<X, u128>,
}

impl<'a> Evaluation<'a> {
    pub fn new(
        read: &'a Read,
        bound: &'a BTreeMap<Symbol, u128>,
        sums: Option<&'a Sums<'a>>,
    ) -> Self {
        Self {
            read,
            bound,
            sums,
            counters: BTreeMap::new(),
            deps: BTreeMap::new(),
            memo: BTreeMap::new(),
        }
    }

    fn deps(&mut self, value: X) -> BTreeSet<u32> {
        if let Some(known) = self.deps.get(&value) {
            return known.clone();
        }
        let node = self.read.node(value).clone();
        let mut found = BTreeSet::new();
        if let Ex::Counter(looped) = node {
            found.insert(looped);
        }
        for operand in operands(&node) {
            found.extend(self.deps(operand));
        }
        if let Ex::Reduce { looped, .. } = node {
            found.remove(&looped);
        }
        self.deps.insert(value, found.clone());
        found
    }

    /// Forget memoized values that read loop `looped`.
    fn forget(&mut self, looped: u32) {
        let stale: Vec<X> = self
            .memo
            .keys()
            .copied()
            .filter(|&value| {
                self.deps
                    .get(&value)
                    .is_some_and(|deps| deps.contains(&looped))
            })
            .collect();
        for value in stale {
            self.memo.remove(&value);
        }
    }

    pub(crate) fn set_counter(&mut self, looped: u32, value: u64) {
        self.counters.insert(looped, value);
        self.forget(looped);
    }

    pub fn value(&mut self, value: X, memory: &Block) -> Result<u128, String> {
        if let Some(&known) = self.memo.get(&value) {
            return Ok(known);
        }
        if let Some(&pinned) = self.bound.get(&Symbol::Value(value)) {
            return Ok(pinned);
        }
        let _ = self.deps(value);
        let node = self.read.node(value).clone();
        let answer = match node {
            Ex::Const(constant) => constant,
            Ex::Entry(bank, register) => {
                *self.bound.get(&Symbol::Entry(bank, register)).ok_or_else(
                    || format!("register {bank:?}{register} unbound"),
                )?
            }
            Ex::Opaque(at) | Ex::Fresh(at) => *self
                .bound
                .get(&Symbol::Answered(at))
                .ok_or_else(|| format!("answer at {at} unbound"))?,
            Ex::Counter(looped) => u128::from(
                *self
                    .counters
                    .get(&looped)
                    .ok_or_else(|| format!("counter {looped} unset"))?,
            ),
            Ex::Load(mem, address) => {
                let address = self.value(address, memory)? as u64;
                let mut bytes = vec![0_u8; usize::from(mem.bytes)];
                memory.read(address, &mut bytes)?;
                eval::loaded(mem, &bytes)
            }
            Ex::Un(op, a) => {
                let a = self.value(a, memory)?;
                eval::unary(op, a)
                    .ok_or_else(|| format!("{op:?} traps on its operands"))?
            }
            Ex::Bin(op, a, b) => {
                let (a, b) = (self.value(a, memory)?, self.value(b, memory)?);
                eval::binary(op, a, b)
                    .ok_or_else(|| format!("{op:?} traps on its operands"))?
            }
            Ex::Select {
                condition,
                condition_bits,
                taken,
                other,
                bits,
            } => {
                let mask = if condition_bits >= 128 {
                    u128::MAX
                } else {
                    (1_u128 << condition_bits) - 1
                };
                let chosen = if self.value(condition, memory)? & mask != 0 {
                    self.value(taken, memory)?
                } else {
                    self.value(other, memory)?
                };
                match bits {
                    32 => chosen & 0xffff_ffff,
                    64 => chosen & u128::from(u64::MAX),
                    _ => chosen,
                }
            }
            Ex::Madd {
                bits,
                left,
                right,
                addend,
            } => {
                let (l, r, a) = (
                    self.value(left, memory)?,
                    self.value(right, memory)?,
                    self.value(addend, memory)?,
                );
                if bits == 32 {
                    u128::from(
                        (l as u32)
                            .wrapping_mul(r as u32)
                            .wrapping_add(a as u32),
                    )
                } else {
                    u128::from(
                        (l as u64)
                            .wrapping_mul(r as u64)
                            .wrapping_add(a as u64),
                    )
                }
            }
            Ex::Reduce {
                looped,
                combiner,
                init,
                value: folded,
            } => {
                if let Some(sums) = self.sums
                    && let Some(sum) = sums(value, &self.counters, memory)
                {
                    sum
                } else {
                    let trip = self
                        .read
                        .looped(looped)
                        .and_then(|looped| looped.trip)
                        .ok_or("reduction of no trip")?;
                    let trip = self.value(trip, memory)? as u64;
                    if trip > MAX_POINTS {
                        return Err(format!("a reduction of {trip} steps"));
                    }
                    let mut accumulator = self.value(init, memory)?;
                    for counter in 0..trip {
                        self.set_counter(looped, counter);
                        let next = self.value(folded, memory)?;
                        accumulator = combine(combiner, accumulator, next)?;
                    }
                    self.counters.remove(&looped);
                    self.forget(looped);
                    accumulator
                }
            }
            Ex::Wide(..)
            | Ex::Call { .. }
            | Ex::Carried(..)
            | Ex::Left(..)
            | Ex::Which(..) => {
                return Err(format!("node {node:?} outside an operation"));
            }
        };
        self.memo.insert(value, answer);
        Ok(answer)
    }
}

/// `accumulator ⊕ value` under `combiner`.
pub fn combine(
    combiner: Combiner,
    accumulator: u128,
    value: u128,
) -> Result<u128, String> {
    match combiner {
        Combiner::Op(op) => eval::binary(op, accumulator, value)
            .ok_or_else(|| format!("{op:?} traps on its operands")),
        Combiner::Choose(choice) => {
            let (left, right) = if choice.swapped {
                (accumulator, value)
            } else {
                (value, accumulator)
            };
            let holds = eval::binary(choice.compare, left, right)
                .ok_or("comparison traps on its operands")?
                != 0;
            let nan = choice.nan && {
                let bits = value as u64;
                let wide = matches!(
                    choice.compare,
                    crate::lift::ir::Bin::FLt64 | crate::lift::ir::Bin::FLe64
                );
                if wide {
                    f64::from_bits(bits).is_nan()
                } else {
                    f32::from_bits(bits as u32).is_nan()
                }
            };
            Ok(if holds || nan { value } else { accumulator })
        }
    }
}

/// Runs `op` over `memory`: every point of its domain in counter order,
/// outer loop first, stores where the predicate holds.
pub fn run(
    read: &Read,
    op: &Op,
    bound: &BTreeMap<Symbol, u128>,
    memory: &mut Block,
    sums: Option<&Sums<'_>>,
) -> Result<(), String> {
    let mut evaluation = Evaluation::new(read, bound, sums);
    let mut trips = Vec::new();
    for dim in &op.domain {
        let trip = dim.trip.ok_or("a loop of no counted trip")?;
        trips.push(evaluation.value(trip, memory)? as u64);
    }
    let points = trips
        .iter()
        .try_fold(1_u64, |points, &trip| points.checked_mul(trip))
        .unwrap_or(u64::MAX);
    if points > MAX_POINTS {
        return Err(format!("a domain of {points} points"));
    }
    if trips.contains(&0) {
        return Ok(());
    }
    let reading = memory_readers(read, &[op.value, op.when, op.target.address]);
    let mut point = vec![0_u64; trips.len()];
    for (dim, &value) in op.domain.iter().zip(&point) {
        evaluation.set_counter(dim.looped, value);
    }
    loop {
        if evaluation.value(op.when, memory)? != 0 {
            let address = evaluation.value(op.target.address, memory)? as u64;
            let value = evaluation.value(op.value, memory)?;
            let bytes = value.to_le_bytes();
            memory
                .write(address, &bytes[..usize::from(op.target.mem.bytes)])?;
            // A store feeds the later loads of the same operation.
            evaluation.memo.retain(|key, _| !reading.contains(key));
        }
        // Next point: the innermost counter first.
        let mut level = point.len();
        loop {
            if level == 0 {
                return Ok(());
            }
            level -= 1;
            point[level] += 1;
            if point[level] < trips[level] {
                break;
            }
            point[level] = 0;
        }
        for index in level..point.len() {
            evaluation.set_counter(op.domain[index].looped, point[index]);
        }
    }
}

/// The nodes under `roots` that read memory.
fn memory_readers(read: &Read, roots: &[X]) -> BTreeSet<X> {
    fn visit(read: &Read, value: X, known: &mut BTreeMap<X, bool>) -> bool {
        if let Some(&answer) = known.get(&value) {
            return answer;
        }
        let node = read.node(value);
        let mut answer = matches!(node, Ex::Load(..));
        for operand in operands(node) {
            answer |= visit(read, operand, known);
        }
        known.insert(value, answer);
        answer
    }
    let mut known = BTreeMap::new();
    for &root in roots {
        visit(read, root, &mut known);
    }
    known
        .into_iter()
        .filter(|(_, answer)| *answer)
        .map(|(value, _)| value)
        .collect()
}

/// The byte span `[first, last]` one affine access of `op` covers over its
/// domain and the trips of the reductions inside, given counter trips.
pub fn span(
    affine: &crate::schedule::tensor::Affine,
    base: u64,
    trips: &BTreeMap<u32, u64>,
    mem: Mem,
) -> (u64, u64) {
    let mut low = base as i128 + i128::from(affine.offset);
    let mut high = low;
    for (looped, &stride) in &affine.strides {
        let trip = trips.get(looped).copied().unwrap_or(1).max(1);
        let reach = i128::from(stride) * i128::from(trip - 1);
        if reach < 0 {
            low += reach
        } else {
            high += reach
        }
    }
    (
        low.max(0) as u64,
        (high + i128::from(mem.bytes) - 1).max(0) as u64,
    )
}
