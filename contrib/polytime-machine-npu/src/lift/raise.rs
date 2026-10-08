//! Loop nests read as domains, reductions, searches and accesses.
//!
//! Each loop of a lifted record is read over its carried slots: a slot that
//! advances by a constant is an induction, a slot an iteration folds one
//! value into by an associative operation is a reduction, a pair of slots a
//! comparison chooses together is a best-of search (`argmax` and `argmin` of
//! any type), and a slot no iteration changes is invariant. A memory cell an
//! iteration reads before it writes, at an address that stays put through the
//! iteration, is carried the same way as a slot. Carried values form a graph
//! by which headers each next value reads, through the loops inside: a value
//! on a cycle of that graph carries a chain, a value reading a chain sees its
//! partial values, and any other value is delayed, the previous iteration's
//! result of that iteration alone. The latch condition against an invariant
//! bound counts the iterations. Every access becomes a base and an index
//! affine in the counters, or an indirect index where the address reads a
//! value the nest computes.
//!
//! A nest whose carried values are inductions, invariants and delayed values
//! and whose trip is counted is a map; one that also reduces is a reduction;
//! one whose iterations end on a data-dependent exit is a search; one holding
//! a chain of no form above is sequential. Calls inside a nest keep its class
//! when the callee is elemental or only reads. A call reads the registers its
//! callee's declaration takes arguments in.

use std::collections::{BTreeMap, BTreeSet};

use crate::lift::{
    access::{Affine, Base, Evolution, Term, decompose},
    calls::Effect,
    ir::{Bin, Callee, Element, Kind, Loop, Node, Region, Stmt, V, Wide},
};

/// How one reduction folds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Combiner {
    Op(Bin),
    /// A 128-bit sum over two slots, low then high.
    Wide,
    /// A choice by a comparison: maximum or minimum of any type.
    Choose(Bin),
}

#[derive(Clone, Debug)]
pub struct Reduction {
    pub slots: Vec<u32>,
    pub combiner: Combiner,
    /// The value each iteration folds in.
    pub value: V,
    /// Where the fold is predicated, the predicate.
    pub mask: Option<V>,
}

/// A best-of search: the value slot, the slots chosen with it, the
/// comparison.
#[derive(Clone, Debug)]
pub struct Best {
    pub value: u32,
    pub carried: Vec<u32>,
    pub compare: Bin,
}

/// How many iterations a loop takes.
#[derive(Clone, Debug)]
pub enum Trip {
    /// Iterations while `first + step·i compare bound` holds.
    Counted {
        first: Affine,
        step: i64,
        compare: Bin,
        bound: Affine,
    },
    /// The loop leaves on a data-dependent condition.
    Searched,
}

/// One access of a nest.
#[derive(Clone, Debug)]
pub struct Access {
    pub at: u32,
    pub write: bool,
    pub bytes: u8,
    pub element: Element,
    pub base: Base,
    pub index: Affine,
    /// The address reads a value the nest computes from memory.
    pub indirect: bool,
    pub predicated: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    Map,
    Reduce,
    Search,
    Sequential,
}

/// How one carried memory cell or slot moves from one iteration into the
/// next.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CellForm {
    /// The value grows by a constant step.
    Induction(i64),
    /// The value is what the iteration before computed, of that iteration
    /// alone.
    Delayed,
    /// The value folds one value per iteration under one combiner.
    Reduction(Combiner),
    /// The value is a chain of no form above.
    Recurrence,
}

/// One memory cell a nest reads before it writes in every iteration.
#[derive(Clone, Debug)]
pub struct Cell {
    pub base: Base,
    pub index: Affine,
    pub form: CellForm,
}

#[derive(Clone, Debug)]
pub struct Nest {
    pub id: u32,
    pub parent: Option<u32>,
    pub trip: Trip,
    pub inductions: Vec<(u32, i64)>,
    pub reductions: Vec<Reduction>,
    pub bests: Vec<Best>,
    pub invariant: usize,
    /// Carried slots whose next value reads no carried chain: the header
    /// of one iteration is what the iteration before computed, a function
    /// of that iteration alone.
    pub delayed: Vec<u32>,
    /// Live carried slots on or behind a chain of no form above.
    pub recurrences: Vec<u32>,
    /// Memory cells the nest carries from one iteration into the next.
    pub frame: Vec<Cell>,
    pub accesses: Vec<Access>,
    /// Calls by effect of their callee.
    pub calls: BTreeMap<Effect, usize>,
    pub class: Class,
    pub span: Vec<(u32, u32)>,
    /// Values of the nest read as format conversions: the converted value,
    /// the conversion.
    pub converts: Vec<(V, crate::lift::format::Convert)>,
}

/// The raised reading of one record.
#[derive(Clone, Debug)]
pub struct Raised {
    pub record: u32,
    pub nests: Vec<Nest>,
}

fn operands(node: Node) -> Vec<V> {
    match node {
        Node::Un(_, a) => vec![a],
        Node::Bin(_, a, b) => vec![a, b],
        Node::Select {
            condition,
            taken,
            other,
            ..
        } => vec![condition, taken, other],
        Node::Madd {
            left,
            right,
            addend,
            ..
        } => vec![left, right, addend],
        Node::Wide(_, operands) => operands.to_vec(),
        _ => Vec::new(),
    }
}

/// The values one statement reads, a call's arguments only where its callee
/// reads that register.
fn read_by(statement: &Stmt, parameters: &BTreeMap<u32, Vec<bool>>) -> Vec<V> {
    let mut read = Vec::new();
    if !matches!(statement.kind, Kind::Def(_)) {
        read.push(statement.when);
    }
    match &statement.kind {
        Kind::Def(_) | Kind::Opaque { .. } | Kind::Trap | Kind::Save { .. } => {
        }
        Kind::Load { address, .. } => read.push(*address),
        Kind::Store { address, value, .. } => read.extend([*address, *value]),
        Kind::Copy {
            destination,
            source,
            bytes,
        }
        | Kind::Move {
            destination,
            source,
            bytes,
        } => read.extend([*destination, *source, *bytes]),
        Kind::Fill {
            destination,
            byte,
            bytes,
        } => read.extend([*destination, *byte, *bytes]),
        Kind::Compare {
            left, right, bytes, ..
        } => read.extend([*left, *right, *bytes]),
        Kind::Atomic {
            address,
            expected,
            source,
            ..
        } => read.extend([*address, *expected, *source]),
        Kind::Call {
            callee, arguments, ..
        } => {
            let read_registers = match callee {
                Callee::Record(record) => parameters.get(record),
                Callee::Address(value) => {
                    read.push(*value);
                    None
                }
            };
            for (position, &value) in arguments.iter().enumerate() {
                if read_registers.is_none_or(|registers| registers[position]) {
                    read.push(value);
                }
            }
        }
        Kind::Host { arguments, .. } => read.extend(arguments.iter().copied()),
        Kind::Loop(looped) => {
            read.extend(looped.inits.iter().copied());
        }
    }
    read
}

/// The registers of [`crate::lift::ir::FILE`] one record takes its declared
/// arguments in, with the stack pointer: integers from the first integer
/// register up (two for a 128-bit integer) and floats from the first float
/// register up, as far as the argument registers reach; the rest arrive on
/// the stack. Every other register holds what the caller left there, which
/// the record saves and restores or overwrites before it reads it.
pub fn declared(
    program: &polytime_core::portable::decode::Program,
    record: u32,
) -> Vec<bool> {
    use polyasm_format::executable::{
        FLOAT_ARGUMENT_REGISTERS, INTEGER_ARGUMENT_REGISTERS, ScalarType,
    };
    let Some(function) = program.function_by_record(record) else {
        return vec![true; crate::lift::ir::FILE];
    };
    let mut taken = vec![false; crate::lift::ir::FILE];
    taken[crate::lift::ir::slot(
        crate::lift::ir::Bank::Int,
        crate::lift::ir::STACK,
    )] = true;
    let (mut ints, mut floats) = (0, 0);
    for param in &function.params {
        let (bank, count) = match param.ty {
            ScalarType::F16 | ScalarType::F32 | ScalarType::F64 => {
                (crate::lift::ir::Bank::Float, 1)
            }
            ScalarType::F128 => (crate::lift::ir::Bank::Float, 2),
            ScalarType::I128 => (crate::lift::ir::Bank::Int, 2),
            _ => (crate::lift::ir::Bank::Int, 1),
        };
        for _ in 0..count {
            match bank {
                crate::lift::ir::Bank::Float
                    if floats < FLOAT_ARGUMENT_REGISTERS =>
                {
                    taken[crate::lift::ir::REGISTERS + floats] = true;
                    floats += 1;
                }
                crate::lift::ir::Bank::Int
                    if ints < INTEGER_ARGUMENT_REGISTERS =>
                {
                    taken[ints] = true;
                    ints += 1;
                }
                _ => {}
            }
        }
    }
    taken
}

/// The registers of [`crate::lift::ir::FILE`] each record reads as it enters,
/// through its callees too, within the registers its declaration takes
/// arguments in.
pub fn parameters(
    program: &polytime_core::portable::decode::Program,
    regions: &BTreeMap<u32, Region>,
) -> BTreeMap<u32, Vec<bool>> {
    let bounds: BTreeMap<u32, Vec<bool>> = regions
        .keys()
        .map(|&record| (record, declared(program, record)))
        .collect();
    let bounded = |record: u32, mut read: Vec<bool>| {
        for (position, held) in read.iter_mut().enumerate() {
            *held &= bounds[&record][position];
        }
        read
    };
    let mut known: BTreeMap<u32, Vec<bool>> = BTreeMap::new();
    let mut entries: BTreeMap<u32, BTreeMap<V, usize>> = BTreeMap::new();
    for (&record, region) in regions {
        let atoms: BTreeMap<V, usize> = region
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(index, node)| match *node {
                Node::Entry(bank, register) => {
                    Some((index as V, crate::lift::ir::slot(bank, register)))
                }
                _ => None,
            })
            .collect();
        let mut read = vec![false; crate::lift::ir::FILE];
        for node in &region.nodes {
            for operand in operands(*node) {
                if let Some(&position) = atoms.get(&operand) {
                    read[position] = true;
                }
            }
        }
        known.insert(record, bounded(record, read));
        entries.insert(record, atoms);
    }
    let mut changed = true;
    while changed {
        changed = false;
        for (&record, region) in regions {
            let atoms = &entries[&record];
            let mut read = known[&record].clone();
            region.walk_unguarded(|statement, _| {
                for value in read_by(statement, &known) {
                    if let Some(&position) = atoms.get(&value) {
                        read[position] = true;
                    }
                }
            });
            let read = bounded(record, read);
            if read != known[&record] {
                known.insert(record, read);
                changed = true;
            }
        }
    }
    known
}

/// The values the record's effects, its control and its answers depend on.
///
/// Roots are the operands of every statement that changes memory, reaches a
/// callee or the host, or traps, the predicates of loops, and the registers
/// the record answers its caller in (`answers`). A carried slot is live where
/// its header is: its entering and next values then are too.
pub fn live(
    region: &Region,
    parameters: &BTreeMap<u32, Vec<bool>>,
    answers: &[bool],
) -> Vec<bool> {
    let mut produced: BTreeMap<V, Vec<V>> = BTreeMap::new();
    let mut headers: BTreeMap<V, (V, V)> = BTreeMap::new();
    let mut leaving: BTreeMap<V, Vec<V>> = BTreeMap::new();
    let mut roots = Vec::new();
    region.walk_unguarded(|statement, _| {
        let read = read_by(statement, parameters);
        match &statement.kind {
            Kind::Load { result, .. } | Kind::Compare { result, .. } => {
                produced.insert(*result, read);
            }
            Kind::Atomic { result, .. } => {
                produced.insert(*result, read.clone());
                roots.extend(read);
            }
            Kind::Call { results, .. } | Kind::Host { results, .. } => {
                for &result in results {
                    produced.insert(result, Vec::new());
                }
                roots.extend(read);
            }
            Kind::Loop(looped) => {
                for (slot, &header) in looped.headers.iter().enumerate() {
                    headers.insert(
                        header,
                        (looped.inits[slot], looped.nexts[slot]),
                    );
                    leaving.insert(
                        looped.leaves[slot],
                        looped
                            .exits
                            .iter()
                            .map(|exit| exit.values[slot])
                            .collect(),
                    );
                }
                leaving.insert(
                    looped.which,
                    looped.exits.iter().map(|exit| exit.when).collect(),
                );
                roots.push(statement.when);
                roots.push(looped.continues);
                roots.extend(looped.exits.iter().map(|exit| exit.when));
            }
            Kind::Def(_) => {}
            _ => roots.extend(read),
        }
    });
    for (slot, &value) in region.returns.iter().enumerate() {
        if answers.get(slot).copied().unwrap_or(true) {
            roots.push(value);
        }
    }
    let mut live = vec![false; region.nodes.len()];
    let mut work = roots;
    while let Some(value) = work.pop() {
        if std::mem::replace(&mut live[value as usize], true) {
            continue;
        }
        work.extend(operands(region.node(value)));
        if let Some(&(init, next)) = headers.get(&value) {
            work.push(init);
            work.push(next);
        }
        if let Some(values) = leaving.get(&value) {
            work.extend(values.iter().copied());
        }
        if let Some(values) = produced.get(&value) {
            work.extend(values.iter().copied());
        }
    }
    live
}

/// The registers of [`crate::lift::ir::FILE`] one record answers its caller in:
/// its declared results and the integer bank a frame save keeps.
pub fn answers(
    program: &polytime_core::portable::decode::Program,
    record: u32,
) -> Vec<bool> {
    use polyasm_format::executable::ScalarType;
    let mut answered = vec![false; crate::lift::ir::FILE];
    let Some(function) = program.function_by_record(record) else {
        return vec![true; crate::lift::ir::FILE];
    };
    let (mut ints, mut floats) = (0, 0);
    for result in &function.returns {
        match result.ty {
            ScalarType::F16
            | ScalarType::F32
            | ScalarType::F64
            | ScalarType::F128 => {
                answered[crate::lift::ir::REGISTERS + floats] = true;
                floats += 1;
            }
            _ => {
                answered[ints] = true;
                ints += 1;
            }
        }
    }
    for bit in 0..u32::BITS {
        if let Some(register) = polyasm_format::saved::named(bit) {
            answered[usize::from(register.number())] = true;
        }
    }
    answered
}

/// Whether `value` is an associative fold of `header`: the combiner, the
/// value folded in, the predicate.
fn fold(
    region: &Region,
    header: V,
    next: V,
) -> Option<(Combiner, V, Option<V>)> {
    match region.node(next) {
        Node::Bin(op, left, right) if associative(op) => {
            if left == header {
                return Some((Combiner::Op(op), right, None));
            }
            if right == header {
                return Some((Combiner::Op(op), left, None));
            }
            None
        }
        Node::Select {
            condition,
            taken,
            other,
            ..
        } => {
            // A predicated fold keeps the header where the predicate is false.
            if other == header
                && let Some((combiner, value, None)) =
                    fold(region, header, taken)
            {
                return Some((combiner, value, Some(condition)));
            }
            if taken == header
                && let Some((combiner, value, None)) =
                    fold(region, header, other)
            {
                return Some((combiner, value, Some(condition)));
            }
            // A choice of the larger or smaller by a comparison of the two.
            if let Node::Bin(compare, a, b) = region.node(condition)
                && comparison(compare)
                && ((a == header && b == taken && other == header)
                    || (b == header && a == taken && other == header)
                    || (a == header && b == other && taken == header)
                    || (b == header && a == other && taken == header))
            {
                let value = if taken == header { other } else { taken };
                return Some((Combiner::Choose(compare), value, None));
            }
            None
        }
        _ => None,
    }
}

const fn associative(op: Bin) -> bool {
    matches!(
        op,
        Bin::Add32
            | Bin::Add64
            | Bin::Mul32
            | Bin::Mul64
            | Bin::And32
            | Bin::And64
            | Bin::Or32
            | Bin::Or64
            | Bin::Xor32
            | Bin::Xor64
            | Bin::MinU32
            | Bin::MinU64
            | Bin::MaxU32
            | Bin::MaxU64
            | Bin::MinS32
            | Bin::MinS64
            | Bin::MaxS32
            | Bin::MaxS64
            | Bin::FAdd32
            | Bin::FAdd64
            | Bin::FMul32
            | Bin::FMul64
            | Bin::FMax32
            | Bin::FMax64
            | Bin::FMin32
            | Bin::FMin64
    )
}

const fn comparison(op: Bin) -> bool {
    matches!(
        op,
        Bin::Ult32
            | Bin::Ult64
            | Bin::Ule32
            | Bin::Ule64
            | Bin::Ugt32
            | Bin::Ugt64
            | Bin::Uge32
            | Bin::Uge64
            | Bin::Slt32
            | Bin::Slt64
            | Bin::Sle32
            | Bin::Sle64
            | Bin::Sgt32
            | Bin::Sgt64
            | Bin::Sge32
            | Bin::Sge64
            | Bin::FLt32
            | Bin::FLt64
            | Bin::FLe32
            | Bin::FLe64
    )
}

/// The conjuncts of a predicate.
fn conjuncts(region: &Region, value: V, into: &mut Vec<V>) {
    match region.node(value) {
        Node::Bin(Bin::And64, left, right) => {
            conjuncts(region, left, into);
            conjuncts(region, right, into);
        }
        _ => into.push(value),
    }
}

/// Every value a value reads, transitively, within one scope and below.
fn reads(
    region: &Region,
    value: V,
    target: V,
    scope: u32,
    seen: &mut BTreeSet<V>,
) -> bool {
    if value == target {
        return true;
    }
    if !seen.insert(value)
        || !region.within(region.scopes[value as usize], scope)
    {
        return false;
    }
    operands(region.node(value))
        .into_iter()
        .any(|operand| reads(region, operand, target, scope, seen))
}

/// Every value `value` reads within `scope`, following the atoms of loops
/// inside to what enters and leaves them.
/// Whether a counted trip of constant ends runs its body at least twice:
/// the condition holds at the first two counter values.
fn twice(trip: &Trip) -> bool {
    let Trip::Counted {
        first,
        step,
        compare,
        bound,
    } = trip
    else {
        return false;
    };
    if !first.is_constant() || !bound.is_constant() {
        return false;
    }
    (0..2_i64).all(|counter| {
        let value = first.constant.wrapping_add(step.wrapping_mul(counter));
        let bound = bound.constant;
        let (unsigned, signed) = match compare {
            Bin::Ult32
            | Bin::Ule32
            | Bin::Ugt32
            | Bin::Uge32
            | Bin::Slt32
            | Bin::Sle32
            | Bin::Sgt32
            | Bin::Sge32
            | Bin::Ne32 => (
                (u64::from(value as u32), u64::from(bound as u32)),
                (i64::from(value as i32), i64::from(bound as i32)),
            ),
            _ => ((value as u64, bound as u64), (value, bound)),
        };
        match compare {
            Bin::Ult32 | Bin::Ult64 => unsigned.0 < unsigned.1,
            Bin::Ule32 | Bin::Ule64 => unsigned.0 <= unsigned.1,
            Bin::Ugt32 | Bin::Ugt64 => unsigned.0 > unsigned.1,
            Bin::Uge32 | Bin::Uge64 => unsigned.0 >= unsigned.1,
            Bin::Slt32 | Bin::Slt64 => signed.0 < signed.1,
            Bin::Sle32 | Bin::Sle64 => signed.0 <= signed.1,
            Bin::Sgt32 | Bin::Sgt64 => signed.0 > signed.1,
            Bin::Sge32 | Bin::Sge64 => signed.0 >= signed.1,
            Bin::Ne32 | Bin::Ne64 => unsigned.0 != unsigned.1,
            _ => false,
        }
    })
}

/// Whether predicate `when` holds only where `which` equals `ordinal`.
pub(crate) fn selects(
    region: &Region,
    when: V,
    which: V,
    ordinal: usize,
    depth: u32,
) -> bool {
    match region.node(when) {
        Node::Bin(Bin::Eq32 | Bin::Eq64, left, right) => {
            let constant =
                |value: V| region.node(value) == Node::Const(ordinal as u128);
            (left == which && constant(right))
                || (right == which && constant(left))
        }
        Node::Bin(Bin::And32 | Bin::And64, left, right) if depth > 0 => {
            selects(region, left, which, ordinal, depth - 1)
                || selects(region, right, which, ordinal, depth - 1)
        }
        _ => false,
    }
}

/// The exits of every loop that end in a trap: the statements after the
/// loop trap where its exit ordinal names them, or the loop around leaves
/// through one of its own exits that ends in a trap.
fn trapping(region: &Region) -> BTreeMap<u32, BTreeSet<usize>> {
    fn go(
        region: &Region,
        body: &[Stmt],
        around: Option<(&Loop, &BTreeSet<usize>)>,
        found: &mut BTreeMap<u32, BTreeSet<usize>>,
    ) {
        let traps: Vec<V> = body
            .iter()
            .filter(|statement| matches!(statement.kind, Kind::Trap))
            .map(|statement| statement.when)
            .collect();
        for statement in body {
            let Kind::Loop(looped) = &statement.kind else {
                continue;
            };
            let mut ends = BTreeSet::new();
            for ordinal in 0..looped.exits.len() {
                let trapped = traps.iter().any(|&when| {
                    selects(region, when, looped.which, ordinal, 4)
                }) || around.is_some_and(|(outer, ending)| {
                    outer.exits.iter().enumerate().any(|(index, exit)| {
                        ending.contains(&index)
                            && selects(
                                region,
                                exit.when,
                                looped.which,
                                ordinal,
                                4,
                            )
                    })
                });
                if trapped {
                    ends.insert(ordinal);
                }
            }
            go(region, &looped.body, Some((looped, &ends)), found);
            found.insert(looped.id, ends);
        }
    }
    let mut found = BTreeMap::new();
    go(region, &region.body, None, &mut found);
    found
}

/// Every value `value` reads within `scope`, following the atoms of loops
/// inside to what enters and leaves them. Exits that end in a trap carry
/// nothing on; a loop inside with one other exit and a counted trip that
/// runs at least twice leaves a slot with what an iteration computed, in
/// place of the value it entered with.
fn depends(
    region: &Region,
    loops: &BTreeMap<u32, &Loop>,
    repeated: &BTreeSet<u32>,
    trapped: &BTreeMap<u32, BTreeSet<usize>>,
    value: V,
    scope: u32,
    seen: &mut BTreeSet<V>,
    reached: &mut BTreeSet<V>,
) {
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        if !seen.insert(value) {
            continue;
        }
        reached.insert(value);
        if !region.within(region.scopes[value as usize], scope) {
            continue;
        }
        let inner = |id: u32| {
            (id + 1 != scope).then(|| loops.get(&id).copied()).flatten()
        };
        match region.node(value) {
            Node::Header(id, slot) => {
                if let Some(looped) = inner(id) {
                    stack.push(looped.inits[slot as usize]);
                    stack.push(looped.nexts[slot as usize]);
                }
            }
            Node::Exit(id, slot) => {
                if let Some(looped) = inner(id) {
                    let ending = trapped.get(&id);
                    let normal: Vec<&crate::lift::ir::LoopExit> = looped
                        .exits
                        .iter()
                        .enumerate()
                        .filter(|(ordinal, _)| {
                            ending
                                .is_none_or(|ending| !ending.contains(ordinal))
                        })
                        .map(|(_, exit)| exit)
                        .collect();
                    let computed = repeated.contains(&id) && normal.len() == 1;
                    for exit in normal {
                        if slot == u32::MAX {
                            stack.push(exit.when);
                            continue;
                        }
                        let left = exit.values[slot as usize];
                        stack.push(
                            if computed && left == looped.headers[slot as usize]
                            {
                                looped.nexts[slot as usize]
                            } else {
                                left
                            },
                        );
                    }
                    if slot != u32::MAX && !computed {
                        stack.push(looped.inits[slot as usize]);
                    }
                }
            }
            node => stack.extend(operands(node)),
        }
    }
}

fn trip(evolution: &mut Evolution<'_>, looped: &Loop) -> Trip {
    let region = evolution.region;
    let mut conditions = Vec::new();
    conjuncts(region, looped.continues, &mut conditions);
    for condition in conditions {
        let Node::Bin(compare, left, right) = region.node(condition) else {
            continue;
        };
        if !matches!(
            compare,
            Bin::Ult32
                | Bin::Ult64
                | Bin::Ule32
                | Bin::Ule64
                | Bin::Slt32
                | Bin::Slt64
                | Bin::Sle32
                | Bin::Sle64
                | Bin::Ne32
                | Bin::Ne64
                | Bin::Ugt32
                | Bin::Ugt64
                | Bin::Sgt32
                | Bin::Sgt64
                | Bin::Uge32
                | Bin::Uge64
                | Bin::Sge32
                | Bin::Sge64
        ) {
            continue;
        }
        let (a, b) = (evolution.evolve(left), evolution.evolve(right));
        let scope = looped.id + 1;
        let invariant = |form: &Affine| {
            form.terms.keys().all(|term| match term {
                Term::Counter(counter) => *counter != looped.id,
                Term::Value(value) => {
                    !region.within(region.scopes[*value as usize], scope)
                }
            })
        };
        if a.stride(looped.id) != 0 && invariant(&b) {
            let step = a.stride(looped.id);
            let mut first = a.clone();
            first.terms.remove(&Term::Counter(looped.id));
            return Trip::Counted {
                first,
                step,
                compare,
                bound: b,
            };
        }
        if b.stride(looped.id) != 0 && invariant(&a) {
            let step = b.stride(looped.id);
            let mut first = b.clone();
            first.terms.remove(&Term::Counter(looped.id));
            return Trip::Counted {
                first,
                step,
                compare,
                bound: a,
            };
        }
    }
    Trip::Searched
}

/// The statements of one loop body and the loops below it, with their loop.
fn statements<'a>(
    body: &'a [Stmt],
    looped: u32,
    into: &mut Vec<(&'a Stmt, u32)>,
) {
    let traps = crate::lift::ir::guards(body);
    for statement in body {
        if !matches!(statement.kind, Kind::Def(_) | Kind::Trap)
            && traps.contains(&statement.when)
        {
            continue;
        }
        into.push((statement, looped));
        if let Kind::Loop(inner) = &statement.kind {
            statements(&inner.body, inner.id, into);
        }
    }
}

/// The conversions one nest spells out: narrow loads widened into floats
/// and floats narrowed into stores.
fn conversions(
    region: &Region,
    inside: &[(&Stmt, u32)],
    loads: &BTreeSet<V>,
) -> Vec<(V, crate::lift::format::Convert)> {
    let mut found = Vec::new();
    let mut tried = BTreeSet::new();
    let mut narrow_loads: BTreeMap<V, u8> = BTreeMap::new();
    for (statement, _) in inside {
        match &statement.kind {
            Kind::Store { mem, value, .. }
                if mem.bytes <= 2 && tried.insert(*value) =>
            {
                if let Some(leaves) =
                    crate::lift::format::inputs(region, *value, 96)
                    && leaves.len() == 1
                    && !loads.contains(leaves.first().unwrap_or(&0))
                    && let Some(&leaf) = leaves.first()
                    && let Some(convert) = crate::lift::format::recognize(
                        region,
                        *value,
                        leaf,
                        32,
                        8 * mem.bytes,
                    )
                {
                    found.push((*value, convert));
                }
            }
            Kind::Load { mem, result, .. } if mem.bytes <= 2 => {
                narrow_loads.insert(*result, mem.bytes);
            }
            _ => {}
        }
    }
    for node in &region.nodes {
        let Node::Bin(op, left, right) = *node else {
            continue;
        };
        if !matches!(
            op,
            Bin::FAdd32
                | Bin::FSub32
                | Bin::FMul32
                | Bin::FDiv32
                | Bin::FMax32
                | Bin::FMin32
                | Bin::FLt32
                | Bin::FLe32
                | Bin::FEq32
        ) {
            continue;
        }
        for operand in [left, right] {
            if !tried.insert(operand) {
                continue;
            }
            let Some(leaves) = crate::lift::format::inputs(region, operand, 32)
            else {
                continue;
            };
            let Some(&leaf) = leaves.first() else {
                continue;
            };
            if leaves.len() != 1 {
                continue;
            }
            let Some(&bytes) = narrow_loads.get(&leaf) else {
                continue;
            };
            if let Some(convert) = crate::lift::format::recognize(
                region,
                operand,
                leaf,
                8 * bytes,
                32,
            ) {
                found.push((operand, convert));
            }
        }
    }
    found
}

/// Raises every loop of one record.
pub fn raise(
    region: &Region,
    effects: &BTreeMap<u32, Effect>,
    parameters: &BTreeMap<u32, Vec<bool>>,
    answered: &[bool],
) -> Raised {
    let mut evolution = Evolution::new(region);
    let alive = live(region, parameters, answered);
    let loads: BTreeSet<V> = evolution.loaded.clone();
    let mut nests = Vec::new();
    let by_id: BTreeMap<u32, &Loop> = region
        .loops()
        .into_iter()
        .map(|looped| (looped.id, looped))
        .collect();
    let repeated: BTreeSet<u32> = region
        .loops()
        .into_iter()
        .filter(|looped| twice(&trip(&mut evolution, looped)))
        .map(|looped| looped.id)
        .collect();
    let trapped = trapping(region);
    for looped in region.loops() {
        let scope = looped.id + 1;
        let around = region.around[looped.id as usize];
        let parent = (around > 0).then(|| around - 1);
        let mut inductions = Vec::new();
        let mut reductions = Vec::new();
        let mut bests = Vec::new();
        let mut invariant = 0;
        let mut recurrences = Vec::new();
        let mut claimed = BTreeSet::new();
        // Wide sums: two slots whose nexts are the halves of one 128-bit add.
        for (slot, &next) in looped.nexts.iter().enumerate() {
            if let Node::Wide(Wide::Add128Low, [a, b, c, d]) = region.node(next)
                && let Some(high) = looped.nexts.iter().position(|&other| {
                    region.node(other)
                        == Node::Wide(Wide::Add128High, [a, b, c, d])
                })
            {
                let (low_header, high_header) =
                    (looped.headers[slot], looped.headers[high]);
                if (a == low_header && b == high_header)
                    || (c == low_header && d == high_header)
                {
                    let value = if a == low_header { c } else { a };
                    reductions.push(Reduction {
                        slots: vec![slot as u32, high as u32],
                        combiner: Combiner::Wide,
                        value,
                        mask: None,
                    });
                    claimed.insert(slot as u32);
                    claimed.insert(high as u32);
                }
            }
        }
        let mut delayed = Vec::new();
        // Carried values: register slots and memory cells, each a header
        // read at the top of an iteration and a next value the iteration
        // leaves behind.
        let mut carried: Vec<(Option<u32>, V, V)> = Vec::new();
        for (slot, (&header, &next)) in
            looped.headers.iter().zip(&looped.nexts).enumerate()
        {
            let slot = slot as u32;
            if claimed.contains(&slot) {
                continue;
            }
            if evolution.invariant.contains_key(&header) || next == header {
                invariant += 1;
                continue;
            }
            if let Some(induction) =
                evolution.inductions.get(&(looped.id, slot))
            {
                inductions.push((slot, induction.step));
                continue;
            }
            // A header nothing live reads is dead.
            if !alive[header as usize] && fold(region, header, next).is_none() {
                invariant += 1;
                continue;
            }
            carried.push((Some(slot), header, next));
        }
        let mut inside = Vec::new();
        statements(&looped.body, looped.id, &mut inside);
        // A cell one iteration reads before it writes, at an address that
        // stays put through the iteration, carries the value one iteration
        // stores into the next.
        let mut cells: Vec<(Base, Affine, Option<V>, Option<V>, bool)> =
            Vec::new();
        for (statement, _) in &inside {
            let (address, loaded, stored) = match &statement.kind {
                Kind::Load {
                    address, result, ..
                } => (*address, Some(*result), None),
                Kind::Store { address, value, .. } => {
                    (*address, None, Some(*value))
                }
                _ => continue,
            };
            let decomposed = decompose(&mut evolution, address);
            let moving = decomposed.index.terms.keys().any(|term| match term {
                Term::Counter(id) => *id == looped.id,
                Term::Value(value) => region.within(region.scopes[*value as usize], scope)
                    && !matches!(region.node(*value), Node::Header(id, _) if id != looped.id),
            });
            if moving {
                continue;
            }
            let at = cells
                .iter()
                .position(|cell| {
                    cell.0 == decomposed.base && cell.1 == decomposed.index
                })
                .unwrap_or_else(|| {
                    cells.push((
                        decomposed.base,
                        decomposed.index.clone(),
                        None,
                        None,
                        false,
                    ));
                    cells.len() - 1
                });
            let cell = &mut cells[at];
            if let Some(result) = loaded
                && cell.2.is_none()
                && cell.3.is_none()
            {
                cell.2 = Some(result);
            }
            if let Some(value) = stored {
                if cell.2.is_none() {
                    cell.4 = true;
                }
                cell.3 = Some(value);
            }
        }
        let mut frame: Vec<Cell> = Vec::new();
        let mut held_cells: Vec<usize> = Vec::new();
        for (index, cell) in cells.iter().enumerate() {
            let (Some(header), Some(next), false) = (cell.2, cell.3, cell.4)
            else {
                continue;
            };
            if next == header {
                continue;
            }
            let local = evolution.local(next, 64);
            if let Some(local) = local
                && local.terms.get(&Term::Value(header)) == Some(&1)
            {
                let mut step = local.clone();
                step.terms.remove(&Term::Value(header));
                if step.is_constant() {
                    frame.push(Cell {
                        base: cell.0,
                        index: cell.1.clone(),
                        form: CellForm::Induction(step.constant),
                    });
                    continue;
                }
            }
            held_cells.push(index);
            carried.push((None, header, next));
        }
        // Which carried values each one's next value reads, through the
        // loops inside too; one on a cycle carries a chain, and one reading
        // a chain sees its partial values.
        let count = carried.len();
        let mut deps: Vec<BTreeSet<usize>> = Vec::with_capacity(count);
        for &(_, _, next) in &carried {
            let mut seen = BTreeSet::new();
            let mut reached = BTreeSet::new();
            depends(
                region,
                &by_id,
                &repeated,
                &trapped,
                next,
                scope,
                &mut seen,
                &mut reached,
            );
            deps.push(
                (0..count)
                    .filter(|&other| reached.contains(&carried[other].1))
                    .collect(),
            );
        }
        let closures: Vec<BTreeSet<usize>> = (0..count)
            .map(|from| {
                let mut stack = vec![from];
                let mut found = BTreeSet::new();
                while let Some(at) = stack.pop() {
                    for &next in &deps[at] {
                        if found.insert(next) {
                            stack.push(next);
                        }
                    }
                }
                found
            })
            .collect();
        let cyclic: Vec<bool> =
            (0..count).map(|at| closures[at].contains(&at)).collect();
        // Two values chosen by one comparison read each other as a pair.
        let shares = |left: usize, right: usize| {
            matches!((region.node(carried[left].2), region.node(carried[right].2)),
            (Node::Select { condition: a, .. }, Node::Select { condition: b, .. }) if a == b)
        };
        let readers_of = |at: usize| {
            (0..count).any(|other| {
                other != at && deps[other].contains(&at) && !shares(other, at)
            })
        };
        for at in 0..count {
            let (slot, header, next) = carried[at];
            let form = if !cyclic[at] {
                if closures[at].iter().any(|&other| cyclic[other]) {
                    CellForm::Recurrence
                } else {
                    CellForm::Delayed
                }
            } else {
                match fold(region, header, next) {
                    Some((combiner, value, mask)) => {
                        // The header feeds only the fold, the predicate's
                        // select and the leaving values.
                        let mut held = BTreeSet::new();
                        let feeds_value =
                            reads(region, value, header, scope, &mut held);
                        if !feeds_value
                            && !readers_of(at)
                            && deps[at].len() == 1
                        {
                            if let Some(slot) = slot {
                                reductions.push(Reduction {
                                    slots: vec![slot],
                                    combiner,
                                    value,
                                    mask,
                                });
                            }
                            CellForm::Reduction(combiner)
                        } else {
                            CellForm::Recurrence
                        }
                    }
                    None => CellForm::Recurrence,
                }
            };
            match (slot, form) {
                (Some(_), CellForm::Reduction(_)) => {}
                (Some(slot), CellForm::Delayed) => delayed.push(slot),
                (Some(slot), _) => recurrences.push(slot),
                (None, form) => {
                    let cell =
                        &cells[held_cells[at - (count - held_cells.len())]];
                    frame.push(Cell {
                        base: cell.0,
                        index: cell.1.clone(),
                        form,
                    });
                }
            }
        }
        // Pairs chosen by one comparison: the best value and what it carries.
        let mut kept = Vec::new();
        for &slot in &recurrences {
            let next = looped.nexts[slot as usize];
            if let Node::Select { condition, .. } = region.node(next)
                && let Some(best) = reductions.iter().position(|reduction| matches!(reduction.combiner, Combiner::Choose(_))
                    && matches!(region.node(looped.nexts[reduction.slots[0] as usize]),
                        Node::Select { condition: chosen, .. } if chosen == condition)) {
                let Combiner::Choose(compare) = reductions[best].combiner else { continue };
                let value = reductions[best].slots[0];
                match bests.iter_mut().find(|held: &&mut Best| held.value == value) {
                    Some(held) => held.carried.push(slot),
                    None => bests.push(Best { value, carried: vec![slot], compare }),
                }
                continue;
            }
            kept.push(slot);
        }
        let recurrences = kept;
        for best in &bests {
            reductions.retain(|reduction| reduction.slots[0] != best.value);
        }
        let trip = trip(&mut evolution, looped);
        let mut accesses = Vec::new();
        let mut calls: BTreeMap<Effect, usize> = BTreeMap::new();
        for (statement, _) in &inside {
            let predicated = statement.when != region.one;
            let (address, write, mem) = match &statement.kind {
                Kind::Load { address, mem, .. } => (*address, false, *mem),
                Kind::Store { address, mem, .. } => (*address, true, *mem),
                Kind::Call { callee, .. } => {
                    let effect = match callee {
                        Callee::Record(record) => {
                            effects.get(record).copied().unwrap_or(Effect::Host)
                        }
                        Callee::Address(_) => Effect::Host,
                    };
                    *calls.entry(effect).or_default() += 1;
                    continue;
                }
                Kind::Host { .. } | Kind::Opaque { .. } => {
                    *calls.entry(Effect::Host).or_default() += 1;
                    continue;
                }
                Kind::Copy { .. }
                | Kind::Move { .. }
                | Kind::Fill { .. }
                | Kind::Atomic { .. } => {
                    *calls.entry(Effect::Writes).or_default() += 1;
                    continue;
                }
                _ => continue,
            };
            let decomposed = decompose(&mut evolution, address);
            // An index reading a value the nest itself computes from
            // memory gathers or scatters; one reading values from outside
            // the nest is a base that stays put.
            let indirect = decomposed.index.values().any(|(value, _)| {
                region.within(region.scopes[value as usize], scope)
            });
            accesses.push(Access {
                at: statement.at,
                write,
                bytes: mem.bytes,
                element: mem.element,
                base: decomposed.base,
                index: decomposed.index,
                indirect,
                predicated,
            });
        }
        let effectful = calls.keys().any(|effect| {
            matches!(
                effect,
                Effect::Writes
                    | Effect::Host
                    | Effect::Allocates
                    | Effect::Frees
            )
        });
        let chained =
            frame.iter().any(|cell| cell.form == CellForm::Recurrence);
        let folded = frame
            .iter()
            .any(|cell| matches!(cell.form, CellForm::Reduction(_)));
        let class = if !recurrences.is_empty() || chained || effectful {
            Class::Sequential
        } else if matches!(trip, Trip::Searched) {
            Class::Search
        } else if !reductions.is_empty() || !bests.is_empty() || folded {
            Class::Reduce
        } else {
            Class::Map
        };
        let mut converts = Vec::new();
        if matches!(class, Class::Map | Class::Reduce) {
            converts = conversions(region, &inside, &loads);
        }
        nests.push(Nest {
            id: looped.id,
            parent,
            trip,
            inductions,
            reductions,
            bests,
            invariant,
            delayed,
            recurrences,
            frame,
            accesses,
            calls,
            class,
            span: looped.span.clone(),
            converts,
        });
    }
    // A nest holding a sequential nest is sequential.
    let sequential: BTreeSet<u32> = nests
        .iter()
        .filter(|nest| nest.class == Class::Sequential)
        .map(|nest| nest.id)
        .collect();
    let parents: BTreeMap<u32, Option<u32>> =
        nests.iter().map(|nest| (nest.id, nest.parent)).collect();
    for id in sequential {
        let mut at = parents.get(&id).copied().flatten();
        while let Some(parent) = at {
            if let Some(nest) = nests.iter_mut().find(|nest| nest.id == parent)
            {
                nest.class = Class::Sequential;
            }
            at = parents.get(&parent).copied().flatten();
        }
    }
    Raised {
        record: region.record,
        nests,
    }
}
