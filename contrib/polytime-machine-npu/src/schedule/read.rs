//! Tensor reading of one lifted record.
//!
//! The record's statements run once symbolically. Frame cells (stack slots
//! reached at constant offsets whose address no call, store or copy takes)
//! hold values the way registers do: a load reads the value the last store
//! left, a predicated store chooses on its predicate, and a cell a loop body
//! writes is carried by that loop like a register. Predicates and
//! conditions take the truth they hold on every run that reaches no trap
//! ([`crate::schedule::facts`]). What stays is one expression graph per record:
//! loads and stores of memory outside the frame at symbolic addresses,
//! values of loop counters, carried quantities and their values after each
//! loop, calls by the effect of their callee.
//!
//! Every loop then reads as a domain: a carried quantity that grows by a
//! constant is an induction over the loop counter, one that keeps its
//! entering value is invariant, one an iteration folds one value into by
//! an operation is a reduction ([`Ex::Reduce`]), and the value a quantity
//! leaves the loop with is its value at the last iteration. The counter
//! bound comes from the continue condition. A store inside a nest is one
//! tensor operation over the nest's domain.

use std::collections::{BTreeMap, BTreeSet};

use crate::lift::{
    calls::Effect,
    eval,
    ir::{
        self, Bank, Bin, Callee, Element, Kind, Loop, Mem, Node, Region, Stmt,
        Un, V, Wide,
    },
};

use crate::schedule::facts::Facts;

/// One value of a read record.
pub type X = u32;

/// One node of the expression graph.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ex {
    Const(u128),
    /// A register as the record was entered.
    Entry(Bank, u8),
    /// The iteration counter of loop `l`, from zero.
    Counter(u32),
    /// Quantity `q` of loop `l` at the head of an iteration.
    Carried(u32, u32),
    /// Quantity `q` of loop `l` as the loop left.
    Left(u32, u32),
    /// The ordinal of the exit loop `l` left by.
    Which(u32),
    /// A load of memory outside the frame.
    Load(Mem, X),
    Un(Un, X),
    Bin(Bin, X, X),
    Select {
        condition: X,
        condition_bits: u8,
        taken: X,
        other: X,
        bits: u8,
    },
    Madd {
        bits: u8,
        left: X,
        right: X,
        addend: X,
    },
    Wide(Wide, [X; 4]),
    /// Register `slot` of what a pure callee answers for `arguments` (the
    /// registers its declaration reads, in file order).
    Call {
        record: u32,
        arguments: Vec<X>,
        slot: u16,
    },
    /// The block an allocation call at program index `at` answered.
    Fresh(u32),
    /// `init ⊕ value(0) ⊕ … ⊕ value(trip − 1)` over the counter of loop
    /// `looped`, folded left by `combiner`.
    Reduce {
        looped: u32,
        combiner: Combiner,
        init: X,
        value: X,
    },
    /// A value the reading gives no meaning: the program index it came from.
    Opaque(u32),
}

/// How a reduction folds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Combiner {
    /// `acc op value`.
    Op(Bin),
    /// `value` replaces `acc` where `compare(value, acc)` holds: maximum and
    /// minimum of any type, the NaN rule of the compare included.
    Choose(Choice),
}

/// The condition a choosing fold replaces its accumulator on.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Choice {
    pub compare: Bin,
    /// The compare reads (accumulator, value) rather than (value,
    /// accumulator).
    pub swapped: bool,
    /// A NaN value also replaces the accumulator.
    pub nan: bool,
}

/// How one carried quantity moves from one iteration into the next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Form {
    Induction(i64),
    Invariant,
    Reduction { combiner: Combiner, value: X },
    Recurrence,
}

#[derive(Clone, Debug)]
pub struct Quantity {
    pub init: X,
    pub next: X,
    pub left: X,
    pub form: Form,
}

/// One loop as the reading holds it.
#[derive(Clone, Debug)]
pub struct LoopRead {
    pub id: u32,
    pub parent: Option<u32>,
    /// Iterations, where the continue condition counts them.
    pub trip: Option<X>,
    pub quantities: Vec<Quantity>,
    /// The loop leaves on a condition no counter bound states.
    pub searched: bool,
    /// Conditions every answering run's iterations hold beside the counter
    /// comparison: checks whose failure leaves the loop toward a trap.
    pub guards: Vec<X>,
    /// Program index of its first step.
    pub at: u32,
}

/// What one statement does to memory or the world.
#[derive(Clone, Debug)]
pub enum Action {
    Store {
        mem: Mem,
        address: X,
        value: X,
    },
    Copy {
        destination: X,
        source: X,
        bytes: X,
        overlapping: bool,
    },
    Fill {
        destination: X,
        byte: X,
        bytes: X,
    },
    /// A callee that reads or writes memory.
    Call {
        record: u32,
        arguments: Vec<X>,
        effect: Effect,
    },
    Free {
        block: X,
    },
    /// A step the reading leaves to the record's own code: host services,
    /// atomics, runtime rows.
    Residue,
}

/// One action with the loops around it, outer first, and its predicate.
#[derive(Clone, Debug)]
pub struct Effectful {
    pub scope: Vec<u32>,
    pub when: X,
    pub at: u32,
    pub action: Action,
}

/// The tensor reading of one record.
#[derive(Clone, Debug, Default)]
pub struct Read {
    pub record: u32,
    pub nodes: Vec<Ex>,
    pub loops: Vec<LoopRead>,
    pub actions: Vec<Effectful>,
    /// Every register of the record's file as it returns.
    pub returns: Vec<X>,
    /// Frame cells the reading promoted.
    pub promoted: usize,
    /// Loads the reading read from frame cells it kept in memory.
    pub frame_loads: usize,
    index: BTreeMap<Ex, X>,
}

/// The stack offset of an address the record forms from its entering
/// stack pointer and constants.
fn stack_offset(region: &Region, value: V, depth: u32) -> Option<i64> {
    if depth == 0 {
        return None;
    }
    match region.node(value) {
        Node::Entry(Bank::Int, ir::STACK) => Some(0),
        Node::Bin(Bin::Add64 | Bin::Add32, a, b) => {
            match (region.node(a), region.node(b)) {
                (_, Node::Const(constant)) => Some(
                    stack_offset(region, a, depth - 1)?
                        .wrapping_add(constant as u64 as i64),
                ),
                (Node::Const(constant), _) => Some(
                    stack_offset(region, b, depth - 1)?
                        .wrapping_add(constant as u64 as i64),
                ),
                _ => None,
            }
        }
        Node::Bin(Bin::Sub64 | Bin::Sub32, a, b) => match region.node(b) {
            Node::Const(constant) => Some(
                stack_offset(region, a, depth - 1)?
                    .wrapping_sub(constant as u64 as i64),
            ),
            _ => None,
        },
        Node::Un(Un::Zext32, inner) => stack_offset(region, inner, depth - 1),
        _ => None,
    }
}

/// Whether a value derives from the stack pointer (an address into the frame).
fn frame_derived(
    region: &Region,
    value: V,
    memo: &mut BTreeMap<V, bool>,
    depth: u32,
) -> bool {
    if let Some(&known) = memo.get(&value) {
        return known;
    }
    if depth == 0 {
        return false;
    }
    let answer = match region.node(value) {
        Node::Entry(Bank::Int, ir::STACK) => true,
        Node::Bin(Bin::Add64 | Bin::Add32 | Bin::Sub64 | Bin::Sub32, a, b) => {
            frame_derived(region, a, memo, depth - 1)
                || frame_derived(region, b, memo, depth - 1)
        }
        Node::Un(Un::Zext32, inner) => {
            frame_derived(region, inner, memo, depth - 1)
        }
        Node::Select { taken, other, .. } => {
            frame_derived(region, taken, memo, depth - 1)
                || frame_derived(region, other, memo, depth - 1)
        }
        _ => false,
    };
    memo.insert(value, answer);
    answer
}

/// Frame cells of one record that hold an entering register's pointer:
/// stack offset to the pointer's byte offset, and every load result read
/// from such a cell.
#[derive(Default)]
struct Spills {
    cells: BTreeMap<i64, Option<i64>>,
    loads: BTreeMap<V, i64>,
}

thread_local! {
    static SPILLS: std::cell::RefCell<Spills> = std::cell::RefCell::new(Spills::default());
}

/// The constant byte offset of `value` from integer register `register` as
/// the record was entered.
fn entry_offset(
    region: &Region,
    value: V,
    register: u8,
    depth: u32,
) -> Option<i64> {
    if depth == 0 {
        return None;
    }
    if let Some(offset) =
        SPILLS.with(|spills| spills.borrow().loads.get(&value).copied())
    {
        return Some(offset);
    }
    match region.node(value) {
        Node::Entry(Bank::Int, at) if at == register => Some(0),
        Node::Bin(Bin::Add64 | Bin::Add32, a, b) => {
            match (region.node(a), region.node(b)) {
                (_, Node::Const(constant)) => Some(
                    entry_offset(region, a, register, depth - 1)?
                        .wrapping_add(constant as u64 as i64),
                ),
                (Node::Const(constant), _) => Some(
                    entry_offset(region, b, register, depth - 1)?
                        .wrapping_add(constant as u64 as i64),
                ),
                _ => None,
            }
        }
        Node::Bin(Bin::Sub64 | Bin::Sub32, a, b) => match region.node(b) {
            Node::Const(constant) => Some(
                entry_offset(region, a, register, depth - 1)?
                    .wrapping_sub(constant as u64 as i64),
            ),
            _ => None,
        },
        Node::Un(Un::Zext32, inner) => {
            entry_offset(region, inner, register, depth - 1)
        }
        // A register merge: the arms that carry the pointer agree on its
        // offset.
        Node::Select { taken, other, .. } => {
            let arms = [taken, other]
                .map(|arm| entry_offset(region, arm, register, depth - 1));
            match arms {
                [Some(a), Some(b)] if a == b => Some(a),
                [Some(a), None]
                    if !entry_derived(
                        region,
                        other,
                        register,
                        &mut BTreeMap::new(),
                        depth - 1,
                    ) =>
                {
                    Some(a)
                }
                [None, Some(b)]
                    if !entry_derived(
                        region,
                        taken,
                        register,
                        &mut BTreeMap::new(),
                        depth - 1,
                    ) =>
                {
                    Some(b)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Whether `value` reads integer register `register` as entered.
fn entry_derived(
    region: &Region,
    value: V,
    register: u8,
    memo: &mut BTreeMap<V, bool>,
    depth: u32,
) -> bool {
    if let Some(&known) = memo.get(&value) {
        return known;
    }
    if depth == 0 {
        return true;
    }
    if SPILLS.with(|spills| spills.borrow().loads.contains_key(&value)) {
        return true;
    }
    let answer = match region.node(value) {
        Node::Entry(Bank::Int, at) => at == register,
        Node::Un(_, a) => entry_derived(region, a, register, memo, depth - 1),
        Node::Bin(_, a, b) => {
            entry_derived(region, a, register, memo, depth - 1)
                || entry_derived(region, b, register, memo, depth - 1)
        }
        Node::Select { taken, other, .. } => {
            entry_derived(region, taken, register, memo, depth - 1)
                || entry_derived(region, other, register, memo, depth - 1)
        }
        Node::Madd {
            left,
            right,
            addend,
            ..
        } => [left, right, addend].into_iter().any(|operand| {
            entry_derived(region, operand, register, memo, depth - 1)
        }),
        Node::Wide(_, operands) => operands.into_iter().any(|operand| {
            entry_derived(region, operand, register, memo, depth - 1)
        }),
        _ => false,
    };
    memo.insert(value, answer);
    answer
}

/// Bytes past each integer argument register that a record reaches through
/// that register at constant offsets, its callees' reach included; `None`
/// where the record stores the pointer, moves it at a computed offset,
/// carries it through a loop or hands it to the host. The frame cells a
/// caller passes by address are then the bytes its callee reaches.
pub fn reaches(
    regions: &BTreeMap<u32, Region>,
    parameters: &BTreeMap<u32, Vec<bool>>,
) -> BTreeMap<u32, Vec<Option<u64>>> {
    let mut known: BTreeMap<u32, Vec<Option<u64>>> = regions
        .keys()
        .map(|&record| (record, vec![Some(0); ir::REGISTERS]))
        .collect();
    // Rounds settle reach through callees; a chain of calls deeper than the
    // rounds reads as unknown.
    for round in 0..8 {
        let mut changed = false;
        for (&record, region) in regions {
            let declared = parameters.get(&record);
            let mut answer = vec![None; ir::REGISTERS];
            for register in 0..ir::REGISTERS as u8 {
                if register == ir::STACK
                    || declared.is_some_and(|declared| {
                        !declared[usize::from(register)]
                    })
                {
                    continue;
                }
                answer[usize::from(register)] =
                    reach_of(region, register, parameters, &known);
            }
            if round == 7 {
                for (slot, value) in answer.iter_mut().enumerate() {
                    if known[&record][slot] != *value {
                        *value = None;
                    }
                }
            }
            if known[&record] != answer {
                changed = true;
                known.insert(record, answer);
            }
        }
        if !changed {
            break;
        }
    }
    known
}

fn reach_of(
    region: &Region,
    register: u8,
    parameters: &BTreeMap<u32, Vec<bool>>,
    known: &BTreeMap<u32, Vec<Option<u64>>>,
) -> Option<u64> {
    // Spills: a load from a frame cell reads the pointer where the last
    // store to that cell before it, in program order, wrote the pointer.
    let mut spills = Spills::default();
    SPILLS.with(|cell| *cell.borrow_mut() = Spills::default());
    for _ in 0..2 {
        let mut cells: BTreeMap<i64, Option<i64>> = BTreeMap::new();
        let mut current: BTreeMap<i64, Option<i64>> = BTreeMap::new();
        let mut loads = BTreeMap::new();
        region.walk(|statement, _| match &statement.kind {
            Kind::Store { address, value, .. }
            | Kind::Save { address, value, .. } => {
                if let Some(slot) = stack_offset(region, *address, 32) {
                    let offset = entry_offset(region, *value, register, 24);
                    current.insert(slot, offset);
                    if offset.is_some() {
                        cells.insert(slot, offset);
                    }
                }
            }
            Kind::Load {
                address, result, ..
            } => {
                if let Some(slot) = stack_offset(region, *address, 32)
                    && let Some(Some(offset)) = current.get(&slot)
                {
                    loads.insert(*result, *offset);
                }
            }
            _ => {}
        });
        spills = Spills { cells, loads };
        let snapshot = Spills {
            cells: spills.cells.clone(),
            loads: spills.loads.clone(),
        };
        SPILLS.with(|cell| *cell.borrow_mut() = snapshot);
    }
    let spilled: BTreeSet<i64> = spills
        .cells
        .iter()
        .filter(|(_, offset)| offset.is_some())
        .map(|(slot, _)| *slot)
        .collect();
    let answer = reach_inner(region, register, parameters, known, &spilled);
    SPILLS.with(|cell| *cell.borrow_mut() = Spills::default());
    answer
}

fn reach_inner(
    region: &Region,
    register: u8,
    parameters: &BTreeMap<u32, Vec<bool>>,
    known: &BTreeMap<u32, Vec<Option<u64>>>,
    spilled: &BTreeSet<i64>,
) -> Option<u64> {
    let mut memo = BTreeMap::new();
    let mut reach = 0_i64;
    let mut used: BTreeSet<V> = BTreeSet::new();
    let mut unknown = false;
    let mut extend = |offset: i64, bytes: i64| {
        reach = reach.max(offset + bytes);
    };
    region.walk(|statement, _| {
        if unknown {
            return;
        }
        let derived = |value: V, memo: &mut BTreeMap<V, bool>| {
            entry_derived(region, value, register, memo, 24)
        };
        match &statement.kind {
            Kind::Load { mem, address, .. }
            | Kind::Store { mem, address, .. }
            | Kind::Save { mem, address, .. }
            | Kind::Atomic { mem, address, .. } => {
                if derived(*address, &mut memo) {
                    match entry_offset(region, *address, register, 24) {
                        Some(offset) => {
                            extend(offset, i64::from(mem.bytes));
                            used.insert(*address);
                        }
                        None => unknown = true,
                    }
                }
                if let Kind::Store {
                    value,
                    address: target,
                    ..
                }
                | Kind::Save {
                    value,
                    address: target,
                    ..
                } = &statement.kind
                    && derived(*value, &mut memo)
                    && !stack_offset(region, *target, 32)
                        .is_some_and(|slot| spilled.contains(&slot))
                {
                    unknown = true;
                }
            }
            Kind::Copy {
                destination,
                source,
                bytes,
            }
            | Kind::Move {
                destination,
                source,
                bytes,
            } => {
                for end in [*destination, *source] {
                    if derived(end, &mut memo) {
                        match (
                            entry_offset(region, end, register, 24),
                            region.node(*bytes),
                        ) {
                            (Some(offset), Node::Const(count)) => {
                                extend(offset, count as i64);
                                used.insert(end);
                            }
                            _ => unknown = true,
                        }
                    }
                }
            }
            Kind::Fill {
                destination, bytes, ..
            } => {
                if derived(*destination, &mut memo) {
                    match (
                        entry_offset(region, *destination, register, 24),
                        region.node(*bytes),
                    ) {
                        (Some(offset), Node::Const(count)) => {
                            extend(offset, count as i64);
                            used.insert(*destination);
                        }
                        _ => unknown = true,
                    }
                }
            }
            Kind::Compare { left, right, .. } => {
                if derived(*left, &mut memo) || derived(*right, &mut memo) {
                    unknown = true;
                }
            }
            Kind::Call {
                callee, arguments, ..
            } => {
                let callee = match callee {
                    Callee::Record(record) => Some(*record),
                    Callee::Address(_) => None,
                };
                let declared =
                    callee.and_then(|record| parameters.get(&record));
                for (slot, &argument) in arguments.iter().enumerate() {
                    if slot == ir::slot(Bank::Int, ir::STACK)
                        || argument == region.zero
                    {
                        continue;
                    }
                    if declared.is_some_and(|declared| {
                        !declared.get(slot).copied().unwrap_or(false)
                    }) {
                        continue;
                    }
                    if !derived(argument, &mut memo) {
                        continue;
                    }
                    let passed = callee
                        .and_then(|record| known.get(&record))
                        .and_then(|reach| reach.get(slot).copied().flatten());
                    match (
                        entry_offset(region, argument, register, 24),
                        passed,
                        slot < ir::REGISTERS,
                    ) {
                        (Some(offset), Some(bytes), true) => {
                            extend(offset, bytes as i64);
                            used.insert(argument);
                        }
                        _ => unknown = true,
                    }
                }
            }
            Kind::Host { arguments, .. } => {
                if arguments.iter().any(|&argument| {
                    argument != region.zero && derived(argument, &mut memo)
                }) {
                    unknown = true;
                }
            }
            Kind::Loop(looped)
                if looped
                    .inits
                    .iter()
                    .any(|&init| derived(init, &mut memo)) =>
            {
                unknown = true;
            }
            _ => {}
        }
    });
    if unknown {
        return None;
    }
    // A derived value an operation other than offsetting or comparing reads
    // reaches memory the walk above leaves unread.
    for node in &region.nodes {
        let operands: Vec<V> = match *node {
            Node::Bin(op, a, b)
                if !matches!(
                    op,
                    Bin::Add64 | Bin::Add32 | Bin::Sub64 | Bin::Sub32
                ) && !crate::schedule::facts::compares(op) =>
            {
                vec![a, b]
            }
            Node::Bin(
                Bin::Add64 | Bin::Add32 | Bin::Sub64 | Bin::Sub32,
                a,
                b,
            ) => {
                let constant =
                    |value: V| matches!(region.node(value), Node::Const(_));
                if constant(a) || constant(b) {
                    Vec::new()
                } else {
                    vec![a, b]
                }
            }
            Node::Madd {
                left,
                right,
                addend,
                ..
            } => vec![left, right, addend],
            _ => Vec::new(),
        };
        for operand in operands {
            if entry_offset(region, operand, register, 24).is_some() {
                return None;
            }
        }
    }
    let _ = used;
    u64::try_from(reach).ok()
}

/// Frame cells whose every access is a plain load or store at a constant
/// offset, and whose address escapes nowhere.
fn promotable(
    region: &Region,
    parameters: &BTreeMap<u32, Vec<bool>>,
    reaches: &BTreeMap<u32, Vec<Option<u64>>>,
    facts: &Facts,
) -> BTreeSet<(i64, u8)> {
    let mut accessed: BTreeMap<i64, BTreeSet<u8>> = BTreeMap::new();
    let mut escaped: Vec<i64> = Vec::new();
    // Frame ranges a callee reaches through an argument: (start, bytes).
    let mut passed: Vec<(i64, i64)> = Vec::new();
    let mut memo = BTreeMap::new();
    let mut addresses: BTreeSet<V> = BTreeSet::new();
    // Statements no answering run reaches touch nothing.
    let mut statements: Vec<Kind> = Vec::new();
    region.walk(|statement, _| {
        if facts.get(statement.when) != Some(false) {
            statements.push(statement.kind.clone())
        }
    });
    // Values whose frame address reaches memory or a callee.
    let mut reached: Vec<V> = Vec::new();
    for kind in &statements {
        match kind {
            Kind::Load { mem, address, .. }
            | Kind::Store { mem, address, .. }
            | Kind::Save { mem, address, .. } => {
                addresses.insert(*address);
                match stack_offset(region, *address, 32) {
                    Some(offset) => {
                        accessed.entry(offset).or_default().insert(mem.bytes);
                    }
                    // A frame access at a computed offset: the frame holds
                    // an array the reading leaves in memory.
                    None => {
                        if frame_derived(region, *address, &mut memo, 32) {
                            ::wasm_direct_core::tracing::debug!(
                                "computed frame access {address}"
                            );
                            escaped.push(i64::MIN);
                        }
                    }
                }
                if let Kind::Store { value, .. } = kind {
                    if frame_derived(region, *value, &mut memo, 32) {
                        ::wasm_direct_core::tracing::debug!(
                            "stored {value} off {:?} at {:?} width {}",
                            stack_offset(region, *value, 32),
                            stack_offset(region, *address, 32),
                            mem.bytes
                        );
                    }
                    reached.push(*value);
                }
            }
            Kind::Copy {
                destination,
                source,
                bytes,
            }
            | Kind::Move {
                destination,
                source,
                bytes,
            } => reached.extend([*destination, *source, *bytes]),
            Kind::Fill {
                destination,
                byte,
                bytes,
            } => reached.extend([*destination, *byte, *bytes]),
            Kind::Compare { left, right, .. } => {
                reached.extend([*left, *right])
            }
            Kind::Atomic {
                address,
                source,
                expected,
                ..
            } => reached.extend([*address, *source, *expected]),
            Kind::Call {
                arguments, callee, ..
            } => {
                // A callee reads the registers its declaration takes; the
                // stack pointer itself passes to every call. A frame address
                // in an argument register reaches the bytes the callee reaches.
                let record = match callee {
                    Callee::Record(record) => Some(*record),
                    Callee::Address(_) => None,
                };
                let declared =
                    record.and_then(|record| parameters.get(&record).cloned());
                let reach = record.and_then(|record| reaches.get(&record));
                for (slot, &argument) in arguments.iter().enumerate() {
                    if argument == region.zero
                        || slot == ir::slot(Bank::Int, ir::STACK)
                    {
                        continue;
                    }
                    if let Some(declared) = &declared
                        && !declared.get(slot).copied().unwrap_or(false)
                    {
                        continue;
                    }
                    let bounded = reach
                        .and_then(|reach| reach.get(slot).copied().flatten());
                    match (stack_offset(region, argument, 32), bounded) {
                        (Some(offset), Some(bytes)) => {
                            ::wasm_direct_core::tracing::debug!(
                                "passed {offset} bytes {bytes} to {record:?} slot {slot}"
                            );
                            passed.push((offset, bytes as i64))
                        }
                        _ => {
                            ::wasm_direct_core::tracing::debug!(
                                "call arg slot {slot} {argument} record {record:?} bounded {bounded:?} off {:?}",
                                stack_offset(region, argument, 32)
                            );
                            reached.push(argument)
                        }
                    }
                }
            }
            Kind::Host { arguments, .. } => {
                for (slot, &argument) in arguments.iter().enumerate() {
                    if argument == region.zero
                        || slot == ir::slot(Bank::Int, ir::STACK)
                    {
                        continue;
                    }
                    reached.push(argument);
                }
            }
            _ => {}
        }
    }
    for value in reached {
        if frame_derived(region, value, &mut memo, 32) {
            ::wasm_direct_core::tracing::debug!(
                "reached {value} off {:?}",
                stack_offset(region, value, 32)
            );
            escaped.push(stack_offset(region, value, 32).unwrap_or(i64::MIN));
        }
    }
    // A frame address an operation other than a load or store reads: the
    // operation reaches the slot through it.
    for (index, node) in region.nodes.iter().enumerate() {
        let index = index as V;
        if addresses.contains(&index) {
            continue;
        }
        let operands: Vec<V> = match *node {
            Node::Bin(op, a, b)
                if !matches!(
                    op,
                    Bin::Add64 | Bin::Add32 | Bin::Sub64 | Bin::Sub32
                ) =>
            {
                vec![a, b]
            }
            Node::Madd {
                left,
                right,
                addend,
                ..
            } => vec![left, right, addend],
            _ => Vec::new(),
        };
        for operand in operands {
            if frame_derived(region, operand, &mut memo, 32) {
                ::wasm_direct_core::tracing::debug!(
                    "operand {operand} of {node:?} off {:?}",
                    stack_offset(region, operand, 32)
                );
                escaped.push(
                    stack_offset(region, operand, 32).unwrap_or(i64::MIN),
                );
            }
        }
    }
    escaped.sort_unstable();
    escaped.dedup();
    // An escaped address reaches every slot from it up to the next escaped
    // address or the frame top.
    let blocked = |offset: i64| -> bool {
        if passed.iter().any(|&(start, bytes)| {
            offset >= start && offset < start + bytes.max(1)
        }) {
            return true;
        }
        let at = escaped.partition_point(|&start| start <= offset);
        if at == 0 {
            return false;
        }
        let start = escaped[at - 1];
        if start == i64::MIN {
            return offset < 0;
        }
        let end = escaped.get(at).copied().unwrap_or(0);
        offset >= start && offset < end.max(start + 1)
    };
    let mut cells = BTreeSet::new();
    for (&offset, widths) in &accessed {
        if widths.len() != 1 || blocked(offset) {
            continue;
        }
        // Overlap with a cell of another offset keeps both in memory.
        let width = *widths.iter().next().unwrap_or(&0);
        let overlaps = accessed
            .range(offset + 1..offset + i64::from(width))
            .next()
            .is_some()
            || accessed.range(..offset).next_back().is_some_and(
                |(&other, widths)| {
                    other + i64::from(*widths.iter().max().unwrap_or(&0))
                        > offset
                },
            );
        if !overlaps {
            cells.insert((offset, width));
        }
    }
    cells
}

struct Reader<'a> {
    region: &'a Region,
    facts: Facts,
    effects: &'a BTreeMap<u32, Effect>,
    parameters: &'a BTreeMap<u32, Vec<bool>>,
    read: Read,
    map: Vec<Option<X>>,
    cells: BTreeMap<i64, X>,
    promotable: BTreeSet<(i64, u8)>,
    scope: Vec<u32>,
    /// The quantity index of each frame cell a loop carries, past its
    /// register slots.
    carried_cells: BTreeMap<u32, Vec<i64>>,
    /// Exit values of the natural exit of each loop: register slots then
    /// cells.
    leaving: BTreeMap<u32, Vec<X>>,
    unknown: X,
    /// Values known to read as 0 or 1 alone.
    booleans: std::cell::RefCell<BTreeMap<X, bool>>,
    /// The exit each loop leaves by on every answering run, where one does.
    natural: BTreeMap<u32, u32>,
}

impl Reader<'_> {
    fn intern(&mut self, node: Ex) -> X {
        if let Some(&known) = self.read.index.get(&node) {
            return known;
        }
        let index = self.read.nodes.len() as X;
        self.read.nodes.push(node.clone());
        self.read.index.insert(node, index);
        index
    }

    fn constant(&mut self, value: u128) -> X {
        self.intern(Ex::Const(value))
    }

    fn node(&self, value: X) -> &Ex {
        &self.read.nodes[value as usize]
    }

    fn as_const(&self, value: X) -> Option<u128> {
        match self.node(value) {
            Ex::Const(constant) => Some(*constant),
            _ => None,
        }
    }

    /// The truth of `value` as a condition: constants alone.
    fn truth(&self, value: X) -> Option<bool> {
        self.as_const(value).map(|constant| constant != 0)
    }

    fn un(&mut self, op: Un, a: X) -> X {
        if let Some(constant) = self.as_const(a)
            && let Some(folded) = eval::unary(op, constant)
        {
            return self.constant(folded);
        }
        // Zero extension of a value that already fits.
        if let (Un::Zext32, Ex::Un(Un::Zext16 | Un::Zext8 | Un::Zext32, _)) =
            (op, self.node(a))
        {
            return a;
        }
        self.intern(Ex::Un(op, a))
    }

    fn bin(&mut self, op: Bin, a: X, b: X) -> X {
        if let (Some(left), Some(right)) = (self.as_const(a), self.as_const(b))
            && let Some(folded) = eval::binary(op, left, right)
        {
            return self.constant(folded);
        }
        match op {
            Bin::And64 | Bin::And32 => {
                if (self.truth(a) == Some(false)
                    || self.truth(b) == Some(false))
                    && self.boolean(a)
                    && self.boolean(b)
                {
                    return self.constant(0);
                }
                if self.as_const(a) == Some(1) && self.boolean(b) {
                    return b;
                }
                if self.as_const(b) == Some(1) && self.boolean(a) {
                    return a;
                }
            }
            Bin::Or64 | Bin::Or32 => {
                if self.as_const(a) == Some(0) {
                    return b;
                }
                if self.as_const(b) == Some(0) {
                    return a;
                }
                if (self.as_const(a) == Some(1) && self.boolean(b))
                    || (self.as_const(b) == Some(1) && self.boolean(a))
                {
                    return self.constant(1);
                }
            }
            Bin::Add64 | Bin::Add32 | Bin::Sub64 | Bin::Sub32 => {
                if self.as_const(b) == Some(0) {
                    return a;
                }
                if matches!(op, Bin::Add64 | Bin::Add32)
                    && self.as_const(a) == Some(0)
                {
                    return b;
                }
            }
            Bin::Mul64 | Bin::Mul32 => {
                if self.as_const(b) == Some(1) {
                    return a;
                }
                if self.as_const(a) == Some(1) {
                    return b;
                }
            }
            Bin::Eq64 | Bin::Eq32
                if self.boolean(a) && self.as_const(b) == Some(0) =>
            {
                // `x == 0` of a negation reads as the inner value.
                if let Ex::Bin(Bin::Eq64 | Bin::Eq32, inner, zero) =
                    *self.node(a)
                    && self.as_const(zero) == Some(0)
                    && self.boolean(inner)
                {
                    return inner;
                }
            }
            Bin::Ne64 | Bin::Ne32
                if self.boolean(a) && self.as_const(b) == Some(0) =>
            {
                return a;
            }
            _ => {}
        }
        self.intern(Ex::Bin(op, a, b))
    }

    fn boolean(&self, value: X) -> bool {
        if let Some(&known) = self.booleans.borrow().get(&value) {
            return known;
        }
        let answer = match self.node(value) {
            Ex::Const(constant) => *constant <= 1,
            Ex::Bin(op, ..) => {
                use Bin::*;
                matches!(
                    op,
                    Eq16 | Eq32
                        | Eq64
                        | Ne16
                        | Ne32
                        | Ne64
                        | Ult32
                        | Ult64
                        | Ule32
                        | Ule64
                        | Ugt32
                        | Ugt64
                        | Uge32
                        | Uge64
                        | Slt32
                        | Slt64
                        | Sle32
                        | Sle64
                        | Sgt32
                        | Sgt64
                        | Sge32
                        | Sge64
                        | FEq32
                        | FEq64
                        | FNe32
                        | FNe64
                        | FLt32
                        | FLt64
                        | FLe32
                        | FLe64
                ) || (matches!(op, And32 | And64 | Or32 | Or64 | Xor32 | Xor64)
                    && if let Ex::Bin(_, a, b) = self.node(value) {
                        self.boolean(*a) && self.boolean(*b)
                    } else {
                        false
                    })
            }
            _ => false,
        };
        self.booleans.borrow_mut().insert(value, answer);
        answer
    }

    fn select(
        &mut self,
        condition: X,
        condition_bits: u8,
        taken: X,
        other: X,
        bits: u8,
    ) -> X {
        if taken == other {
            return taken;
        }
        if let Some(constant) = self.as_const(condition) {
            let mask = if condition_bits >= 128 {
                u128::MAX
            } else {
                (1_u128 << condition_bits) - 1
            };
            let chosen = if constant & mask != 0 { taken } else { other };
            return self.cut(chosen, bits);
        }
        self.intern(Ex::Select {
            condition,
            condition_bits,
            taken,
            other,
            bits,
        })
    }

    /// `value` cut to its low `bits`.
    fn cut(&mut self, value: X, bits: u8) -> X {
        if bits >= 128 {
            return value;
        }
        if let Some(constant) = self.as_const(value) {
            return self.constant(constant & ((1_u128 << bits) - 1));
        }
        value
    }

    /// The expression of one lifted node.
    fn tr(&mut self, value: V) -> X {
        if let Some(known) = self.map[value as usize] {
            return known;
        }
        if let Some(truth) = self.facts.predicate(self.region, value) {
            // A predicate the no-trap rule settles reads as its constant,
            // where the node is a predicate (constants stay themselves).
            if !matches!(self.region.node(value), Node::Const(_)) {
                let answer = self.constant(u128::from(truth));
                self.map[value as usize] = Some(answer);
                return answer;
            }
        }
        let answer = match self.region.node(value) {
            Node::Const(constant) => self.constant(constant),
            Node::Entry(bank, register) => {
                self.intern(Ex::Entry(bank, register))
            }
            Node::Header(looped, slot) => {
                self.intern(Ex::Carried(looped, slot))
            }
            // A loop whose other exits lead to traps leaves by its natural
            // exit.
            Node::Exit(looped, u32::MAX) => match self.natural.get(&looped) {
                Some(&exit) => self.constant(u128::from(exit)),
                None => self.intern(Ex::Which(looped)),
            },
            Node::Exit(looped, slot) => self.intern(Ex::Left(looped, slot)),
            Node::Result(..) | Node::Undefined => self.unknown,
            Node::Un(op, a) => {
                let a = self.tr(a);
                self.un(op, a)
            }
            Node::Bin(op, a, b) => {
                let (a, b) = (self.tr(a), self.tr(b));
                self.bin(op, a, b)
            }
            Node::Select {
                condition,
                condition_bits,
                taken,
                other,
                bits,
            } => {
                let condition = self.tr(condition);
                let (taken, other) = (self.tr(taken), self.tr(other));
                self.select(condition, condition_bits, taken, other, bits)
            }
            Node::Madd {
                bits,
                left,
                right,
                addend,
            } => {
                let (left, right, addend) =
                    (self.tr(left), self.tr(right), self.tr(addend));
                self.intern(Ex::Madd {
                    bits,
                    left,
                    right,
                    addend,
                })
            }
            Node::Wide(op, operands) => {
                let operands = operands.map(|operand| self.tr(operand));
                self.intern(Ex::Wide(op, operands))
            }
        };
        self.map[value as usize] = Some(answer);
        answer
    }

    fn frame_cell(&self, address: V, bytes: u8) -> Option<i64> {
        let offset = stack_offset(self.region, address, 32)?;
        self.promotable.contains(&(offset, bytes)).then_some(offset)
    }

    fn act(&mut self, when: X, at: u32, action: Action) {
        self.read.actions.push(Effectful {
            scope: self.scope.clone(),
            when,
            at,
            action,
        });
    }

    fn walk(&mut self, statements: &[Stmt]) {
        for statement in statements {
            if matches!(statement.kind, Kind::Def(_) | Kind::Trap) {
                continue;
            }
            let when = self.tr(statement.when);
            if self.truth(when) == Some(false) {
                // The statement runs on no answering run: its results read
                // as opaque.
                self.forget(statement);
                continue;
            }
            match &statement.kind {
                Kind::Def(_) | Kind::Trap => {}
                Kind::Load {
                    mem,
                    address,
                    result,
                } => {
                    let value = match self.frame_cell(*address, mem.bytes) {
                        Some(offset) => self
                            .cells
                            .get(&offset)
                            .copied()
                            .unwrap_or(self.unknown),
                        None => {
                            if stack_offset(self.region, *address, 32).is_some()
                            {
                                self.read.frame_loads += 1;
                            }
                            let address = self.tr(*address);
                            self.intern(Ex::Load(*mem, address))
                        }
                    };
                    let value = if self.truth(when) == Some(true) {
                        value
                    } else {
                        // A load under a condition answers its value where it
                        // runs.
                        value
                    };
                    self.map[*result as usize] = Some(value);
                }
                Kind::Store {
                    mem,
                    address,
                    value,
                } => {
                    let stored = self.tr(*value);
                    match self.frame_cell(*address, mem.bytes) {
                        Some(offset) => {
                            let next = if self.truth(when) == Some(true) {
                                stored
                            } else {
                                let old = self
                                    .cells
                                    .get(&offset)
                                    .copied()
                                    .unwrap_or(self.unknown);
                                self.select(when, 64, stored, old, 128)
                            };
                            self.cells.insert(offset, next);
                        }
                        None => {
                            let address = self.tr(*address);
                            self.act(
                                when,
                                statement.at,
                                Action::Store {
                                    mem: *mem,
                                    address,
                                    value: stored,
                                },
                            );
                        }
                    }
                }
                Kind::Save { .. } => {}
                Kind::Copy {
                    destination,
                    source,
                    bytes,
                }
                | Kind::Move {
                    destination,
                    source,
                    bytes,
                } => {
                    let overlapping =
                        matches!(statement.kind, Kind::Move { .. });
                    let (destination, source, bytes) = (
                        self.tr(*destination),
                        self.tr(*source),
                        self.tr(*bytes),
                    );
                    self.act(
                        when,
                        statement.at,
                        Action::Copy {
                            destination,
                            source,
                            bytes,
                            overlapping,
                        },
                    );
                }
                Kind::Fill {
                    destination,
                    byte,
                    bytes,
                } => {
                    let (destination, byte, bytes) = (
                        self.tr(*destination),
                        self.tr(*byte),
                        self.tr(*bytes),
                    );
                    self.act(
                        when,
                        statement.at,
                        Action::Fill {
                            destination,
                            byte,
                            bytes,
                        },
                    );
                }
                Kind::Compare { result, .. } | Kind::Atomic { result, .. } => {
                    self.map[*result as usize] =
                        Some(self.intern(Ex::Opaque(statement.at)));
                    self.act(when, statement.at, Action::Residue);
                }
                Kind::Call {
                    callee,
                    arguments,
                    results,
                } => self.call(statement, when, callee, arguments, results),
                Kind::Host { results, .. } => {
                    for &result in results {
                        self.map[result as usize] =
                            Some(self.intern(Ex::Opaque(statement.at)));
                    }
                    self.act(when, statement.at, Action::Residue);
                }
                Kind::Opaque { .. } => {
                    self.act(when, statement.at, Action::Residue)
                }
                Kind::Loop(looped) => self.looped(looped, when, statement.at),
            }
        }
    }

    /// Results of a statement no answering run reaches.
    fn forget(&mut self, statement: &Stmt) {
        let opaque = self.intern(Ex::Opaque(statement.at));
        match &statement.kind {
            Kind::Load { result, .. }
            | Kind::Compare { result, .. }
            | Kind::Atomic { result, .. } => {
                self.map[*result as usize] = Some(opaque)
            }
            Kind::Call { results, .. } | Kind::Host { results, .. } => {
                for &result in results {
                    self.map[result as usize] = Some(opaque);
                }
            }
            _ => {}
        }
    }

    fn call(
        &mut self,
        statement: &Stmt,
        when: X,
        callee: &Callee,
        arguments: &[V],
        results: &[V],
    ) {
        let record = match callee {
            Callee::Record(record) => Some(*record),
            Callee::Address(_) => None,
        };
        let effect = record
            .and_then(|record| self.effects.get(&record).copied())
            .unwrap_or(Effect::Host);
        let declared = record
            .and_then(|record| self.parameters.get(&record).cloned())
            .unwrap_or_else(|| vec![true; arguments.len()]);
        let passed: Vec<X> = arguments
            .iter()
            .zip(declared.iter().chain(std::iter::repeat(&false)))
            .filter(|(_, read)| **read)
            .map(|(argument, _)| *argument)
            .collect::<Vec<_>>()
            .into_iter()
            .map(|argument| self.tr(argument))
            .collect();
        match (effect, record) {
            (Effect::Elemental, Some(record)) => {
                for (slot, &result) in results.iter().enumerate() {
                    let value = self.intern(Ex::Call {
                        record,
                        arguments: passed.clone(),
                        slot: slot as u16,
                    });
                    self.map[result as usize] = Some(value);
                }
                // Registers the callee keeps answer as passed.
                for (slot, &result) in results.iter().enumerate() {
                    if slot == ir::slot(Bank::Int, ir::STACK) {
                        let stack = self.tr(arguments[slot]);
                        self.map[result as usize] = Some(stack);
                    }
                }
            }
            (Effect::Allocates, _) => {
                let fresh = self.intern(Ex::Fresh(statement.at));
                for (slot, &result) in results.iter().enumerate() {
                    let value = if slot == 0 {
                        fresh
                    } else if slot < arguments.len() && slot >= 1 {
                        self.tr(arguments[slot])
                    } else {
                        self.intern(Ex::Opaque(statement.at))
                    };
                    self.map[result as usize] = Some(value);
                }
                let _ = when;
                self.act(
                    when,
                    statement.at,
                    Action::Call {
                        record: record.unwrap_or(u32::MAX),
                        arguments: passed,
                        effect,
                    },
                );
            }
            (Effect::Frees, _) => {
                let block = passed.first().copied().unwrap_or(self.unknown);
                for (slot, &result) in results.iter().enumerate() {
                    let value = if slot < arguments.len() {
                        self.tr(arguments[slot])
                    } else {
                        self.unknown
                    };
                    self.map[result as usize] = Some(value);
                }
                self.act(when, statement.at, Action::Free { block });
            }
            _ => {
                let opaque = self.intern(Ex::Opaque(statement.at));
                for &result in results {
                    self.map[result as usize] = Some(opaque);
                }
                // The stack pointer comes back as passed.
                if let Some(&result) =
                    results.get(ir::slot(Bank::Int, ir::STACK))
                {
                    let stack =
                        self.tr(arguments[ir::slot(Bank::Int, ir::STACK)]);
                    self.map[result as usize] = Some(stack);
                }
                self.act(
                    when,
                    statement.at,
                    Action::Call {
                        record: record.unwrap_or(u32::MAX),
                        arguments: passed,
                        effect,
                    },
                );
            }
        }
    }

    fn written_cells(&self, statements: &[Stmt], found: &mut BTreeSet<i64>) {
        for statement in statements {
            match &statement.kind {
                Kind::Store { mem, address, .. } => {
                    if let Some(offset) = self.frame_cell(*address, mem.bytes) {
                        found.insert(offset);
                    }
                }
                Kind::Loop(looped) => self.written_cells(&looped.body, found),
                _ => {}
            }
        }
    }

    fn looped(&mut self, looped: &Loop, when: X, at: u32) {
        let id = looped.id;
        let registers = looped.headers.len() as u32;
        let mut written = BTreeSet::new();
        self.written_cells(&looped.body, &mut written);
        let written: Vec<i64> = written.into_iter().collect();
        let mut quantities = Vec::new();
        for &init in &looped.inits {
            let init = self.tr(init);
            quantities.push(Quantity {
                init,
                next: init,
                left: init,
                form: Form::Recurrence,
            });
        }
        let outer = self.cells.clone();
        for (index, &offset) in written.iter().enumerate() {
            let init = outer.get(&offset).copied().unwrap_or(self.unknown);
            quantities.push(Quantity {
                init,
                next: init,
                left: init,
                form: Form::Recurrence,
            });
            let carried =
                self.intern(Ex::Carried(id, registers + index as u32));
            self.cells.insert(offset, carried);
        }
        self.carried_cells.insert(id, written.clone());
        self.scope.push(id);
        self.walk(&looped.body);
        self.scope.pop();
        // The latch takes the iteration on: values under its condition.
        let continues = self.tr(looped.continues);
        let mut overrides = BTreeMap::new();
        self.implied(continues, true, &mut overrides);
        for (slot, &next) in looped.nexts.iter().enumerate() {
            let next = self.tr(next);
            quantities[slot].next = self.assume(next, &overrides);
        }
        let ends: Vec<X> = written
            .iter()
            .map(|offset| {
                self.cells.get(offset).copied().unwrap_or(self.unknown)
            })
            .collect();
        for (index, &end) in ends.iter().enumerate() {
            quantities[registers as usize + index].next =
                self.assume(end, &overrides);
        }
        // The natural exit: the one exit whose condition the no-trap rule
        // leaves open. Where several stay open and the continue condition
        // joins one counter comparison with checks, the checks hold on every
        // answering run (they guard the loop) and the exit left open under
        // them is the natural one.
        let exits: Vec<V> = looped.exits.iter().map(|exit| exit.when).collect();
        let mut open: Vec<usize> = Vec::new();
        for (index, &when) in exits.iter().enumerate() {
            if self.facts.get(when) == Some(false) {
                continue;
            }
            let condition = self.tr(when);
            if self.truth(condition) == Some(false) {
                continue;
            }
            open.push(index);
        }
        let mut guards = Vec::new();
        let mut counted = self.trip(id, continues, &quantities);
        if counted.is_none() {
            let mut conjuncts = Vec::new();
            self.conjuncts(continues, &mut conjuncts);
            let trips: Vec<(usize, X)> = conjuncts
                .iter()
                .enumerate()
                .filter_map(|(index, &conjunct)| {
                    self.trip(id, conjunct, &quantities)
                        .map(|trip| (index, trip))
                })
                .collect();
            if trips.len() == 1 {
                let (counter, trip) = trips[0];
                guards = conjuncts
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| *index != counter)
                    .map(|(_, &guard)| guard)
                    .collect();
                let mut assumed = BTreeMap::new();
                for &guard in &guards {
                    self.implied(guard, true, &mut assumed);
                }
                let left_open: Vec<usize> = open
                    .iter()
                    .copied()
                    .filter(|&exit| {
                        let condition = self.tr(looped.exits[exit].when);
                        let condition = self.assume(condition, &assumed);
                        self.truth(condition) != Some(false)
                    })
                    .collect();
                if left_open.len() == 1 {
                    open = left_open;
                    counted = Some(trip);
                } else {
                    guards.clear();
                }
            }
        }
        let mut searched = open.len() != 1;
        if open.len() == 1 {
            self.natural.insert(id, open[0] as u32);
        }
        let mut leaving = Vec::new();
        if let Some(&exit) = open.first() {
            let condition = self.tr(looped.exits[exit].when);
            let mut overrides = BTreeMap::new();
            overrides.insert(condition, true);
            overrides.insert(continues, false);
            for &value in &looped.exits[exit].values {
                let value = self.tr(value);
                leaving.push(self.assume(value, &overrides));
            }
            for &end in &ends {
                leaving.push(self.assume(end, &overrides));
            }
        }
        // The counter bound from the continue condition.
        let trip = counted;
        if trip.is_none() {
            searched = true;
        }
        for (index, quantity) in quantities.iter_mut().enumerate() {
            quantity.left =
                leaving.get(index).copied().unwrap_or(quantity.next);
        }
        self.leaving.insert(id, leaving);
        let parent = self.scope.last().copied();
        let _ = when;
        self.read.loops.push(LoopRead {
            id,
            parent,
            trip,
            quantities,
            searched,
            guards,
            at,
        });
        // After the loop the written cells hold their leaving values.
        self.cells = outer;
        for (index, &offset) in written.iter().enumerate() {
            let left = self.intern(Ex::Left(id, registers + index as u32));
            self.cells.insert(offset, left);
        }
    }

    /// `value` holding `truth`, with what that settles: the operand of a
    /// negation, the conjuncts of a true `and`.
    fn implied(&self, value: X, truth: bool, found: &mut BTreeMap<X, bool>) {
        if found.insert(value, truth).is_some() {
            return;
        }
        match *self.node(value) {
            Ex::Bin(Bin::Eq64 | Bin::Eq32, inner, zero)
                if self.as_const(zero) == Some(0) && self.boolean(inner) =>
            {
                self.implied(inner, !truth, found)
            }
            Ex::Bin(Bin::Ne64 | Bin::Ne32, inner, zero)
                if self.as_const(zero) == Some(0) && self.boolean(inner) =>
            {
                self.implied(inner, truth, found)
            }
            Ex::Bin(Bin::And64 | Bin::And32, a, b)
                if truth && self.boolean(a) && self.boolean(b) =>
            {
                self.implied(a, true, found);
                self.implied(b, true, found);
            }
            Ex::Bin(Bin::Or64 | Bin::Or32, a, b)
                if !truth && self.boolean(a) && self.boolean(b) =>
            {
                self.implied(a, false, found);
                self.implied(b, false, found);
            }
            _ => {}
        }
    }

    /// The operands of an `and` tree of booleans, left to right.
    fn conjuncts(&self, value: X, found: &mut Vec<X>) {
        let mut seen = BTreeSet::new();
        let mut stack = vec![value];
        while let Some(at) = stack.pop() {
            if !seen.insert(at) {
                continue;
            }
            match *self.node(at) {
                Ex::Bin(Bin::And64 | Bin::And32, a, b)
                    if self.boolean(a) && self.boolean(b) =>
                {
                    stack.extend([b, a])
                }
                _ => found.push(at),
            }
        }
    }

    /// `value` rebuilt with the truth of the conditions in `overrides`.
    fn assume(&mut self, value: X, overrides: &BTreeMap<X, bool>) -> X {
        let mut memo = BTreeMap::new();
        self.assume_in(value, overrides, &mut memo, 64)
    }

    fn assume_in(
        &mut self,
        value: X,
        overrides: &BTreeMap<X, bool>,
        memo: &mut BTreeMap<X, X>,
        depth: u32,
    ) -> X {
        if let Some(&truth) = overrides.get(&value) {
            return self.constant(u128::from(truth));
        }
        if let Some(&known) = memo.get(&value) {
            return known;
        }
        if depth == 0 {
            return value;
        }
        let answer = match self.node(value).clone() {
            Ex::Select {
                condition,
                condition_bits,
                taken,
                other,
                bits,
            } => {
                let condition =
                    self.assume_in(condition, overrides, memo, depth - 1);
                let taken = self.assume_in(taken, overrides, memo, depth - 1);
                let other = self.assume_in(other, overrides, memo, depth - 1);
                self.select(condition, condition_bits, taken, other, bits)
            }
            Ex::Bin(op, a, b)
                if matches!(
                    op,
                    Bin::And64
                        | Bin::And32
                        | Bin::Or64
                        | Bin::Or32
                        | Bin::Eq64
                        | Bin::Eq32
                        | Bin::Ne64
                        | Bin::Ne32
                        | Bin::Xor64
                        | Bin::Xor32
                ) =>
            {
                let a = self.assume_in(a, overrides, memo, depth - 1);
                let b = self.assume_in(b, overrides, memo, depth - 1);
                self.bin(op, a, b)
            }
            Ex::Bin(op, a, b) => {
                let a = self.assume_in(a, overrides, memo, depth - 1);
                let b = self.assume_in(b, overrides, memo, depth - 1);
                self.bin(op, a, b)
            }
            Ex::Un(op, a) => {
                let a = self.assume_in(a, overrides, memo, depth - 1);
                self.un(op, a)
            }
            _ => value,
        };
        memo.insert(value, answer);
        answer
    }

    /// Iterations of loop `id` where its continue condition compares an
    /// induction's next value against a bound the loop keeps fixed.
    fn trip(
        &mut self,
        id: u32,
        continues: X,
        quantities: &[Quantity],
    ) -> Option<X> {
        // Inductions over register slots and cells: next = header + step.
        let mut steps: BTreeMap<X, (X, i64)> = BTreeMap::new();
        for (index, quantity) in quantities.iter().enumerate() {
            let header = self.intern(Ex::Carried(id, index as u32));
            if let Ex::Bin(Bin::Add32 | Bin::Add64, a, b) =
                *self.node(quantity.next)
                && a == header
                && let Some(step) = self.as_const(b)
            {
                let step = sign(step, self.width_of(quantity.next));
                if step != 0 {
                    steps.insert(quantity.next, (quantity.init, step));
                }
            }
        }
        let (stop_on_equal, left, right) = match *self.node(continues) {
            // continue while next != bound
            Ex::Bin(Bin::Ne32 | Bin::Ne64, a, b) => (true, a, b),
            Ex::Bin(Bin::Eq32 | Bin::Eq64, inner, zero)
                if self.as_const(zero) == Some(0) =>
            {
                match *self.node(inner) {
                    Ex::Bin(Bin::Eq32 | Bin::Eq64, a, b) => (true, a, b),
                    Ex::Bin(
                        Bin::Uge32 | Bin::Uge64 | Bin::Sge32 | Bin::Sge64,
                        a,
                        b,
                    ) => (false, a, b),
                    _ => return None,
                }
            }
            // continue while next < bound
            Ex::Bin(
                Bin::Ult32 | Bin::Ult64 | Bin::Slt32 | Bin::Slt64,
                a,
                b,
            ) => (false, a, b),
            Ex::Bin(
                Bin::Ugt32 | Bin::Ugt64 | Bin::Sgt32 | Bin::Sgt64,
                b,
                a,
            ) => (false, a, b),
            _ => return None,
        };
        let (next, bound) = if steps.contains_key(&left) {
            (left, right)
        } else if steps.contains_key(&right) {
            (right, left)
        } else {
            return None;
        };
        if self.mentions_loop(bound, id) {
            return None;
        }
        let (init, step) = steps[&next];
        // Iterations n with init + step·n reaching the bound: (bound − init) /
        // step.
        let span = self.bin(Bin::Sub64, bound, init);
        let span = if step == 1 {
            span
        } else if step > 0 {
            let _ = stop_on_equal;
            let round = self.constant((step - 1) as u128);
            let raised = self.bin(Bin::Add64, span, round);
            let divisor = self.constant(step as u128);
            self.bin(Bin::DivU64, raised, divisor)
        } else {
            return None;
        };
        Some(span)
    }

    fn width_of(&self, value: X) -> u32 {
        match self.node(value) {
            Ex::Bin(op, ..) if format!("{op:?}").ends_with("32") => 32,
            _ => 64,
        }
    }

    /// Whether `value` reads anything loop `id` carries or counts.
    fn mentions_loop(&self, value: X, id: u32) -> bool {
        let mut stack = vec![value];
        let mut seen = BTreeSet::new();
        while let Some(at) = stack.pop() {
            if !seen.insert(at) {
                continue;
            }
            match self.node(at) {
                Ex::Carried(looped, _) | Ex::Counter(looped)
                    if *looped == id =>
                {
                    return true;
                }
                Ex::Un(_, a) => stack.push(*a),
                Ex::Bin(_, a, b) => stack.extend([*a, *b]),
                Ex::Select {
                    condition,
                    taken,
                    other,
                    ..
                } => stack.extend([*condition, *taken, *other]),
                Ex::Madd {
                    left,
                    right,
                    addend,
                    ..
                } => stack.extend([*left, *right, *addend]),
                Ex::Wide(_, operands) => stack.extend(operands.iter().copied()),
                Ex::Load(_, address) => stack.push(*address),
                Ex::Call { arguments, .. } => {
                    stack.extend(arguments.iter().copied())
                }
                Ex::Reduce { init, value, .. } => stack.extend([*init, *value]),
                _ => {}
            }
        }
        false
    }
}

fn sign(value: u128, bits: u32) -> i64 {
    if bits == 32 {
        value as u32 as i32 as i64
    } else {
        value as u64 as i64
    }
}

/// What reading one record knows of the others: each callee's effect, its
/// declared argument registers and the bytes it reaches through each.
pub struct Context {
    pub effects: BTreeMap<u32, Effect>,
    pub parameters: BTreeMap<u32, Vec<bool>>,
    pub reaches: BTreeMap<u32, Vec<Option<u64>>>,
}

impl Context {
    pub fn of(
        program: &polytime_core::portable::decode::Program,
        regions: &BTreeMap<u32, Region>,
        names: &dyn Fn(u32) -> Option<String>,
    ) -> Self {
        let effects = crate::lift::calls::effects(regions, names);
        let parameters = crate::lift::raise::parameters(program, regions);
        let reaches = reaches(regions, &parameters);
        Self {
            effects,
            parameters,
            reaches,
        }
    }
}

/// Reads one lifted record.
pub fn read(region: &Region, context: &Context) -> Read {
    let (effects, parameters) = (&context.effects, &context.parameters);
    let facts = Facts::of(region);
    let promotable = promotable(region, parameters, &context.reaches, &facts);
    let mut reader = Reader {
        region,
        facts,
        effects,
        parameters,
        read: Read {
            record: region.record,
            promoted: promotable.len(),
            ..Read::default()
        },
        map: vec![None; region.nodes.len()],
        cells: BTreeMap::new(),
        promotable,
        scope: Vec::new(),
        carried_cells: BTreeMap::new(),
        leaving: BTreeMap::new(),
        unknown: 0,
        booleans: std::cell::RefCell::new(BTreeMap::new()),
        natural: BTreeMap::new(),
    };
    reader.unknown = reader.intern(Ex::Opaque(u32::MAX));
    reader.walk(&region.body);
    reader.read.returns = region
        .returns
        .iter()
        .map(|&value| reader.tr(value))
        .collect();
    reader.read.loops.sort_by_key(|looped| looped.id);
    let mut read = reader.read;
    crate::schedule::normal::normalize(&mut read);
    read
}

impl Read {
    pub fn node(&self, value: X) -> &Ex {
        &self.nodes[value as usize]
    }

    pub fn intern(&mut self, node: Ex) -> X {
        if let Some(&known) = self.index.get(&node) {
            return known;
        }
        let index = self.nodes.len() as X;
        self.nodes.push(node.clone());
        self.index.insert(node, index);
        index
    }

    pub fn looped(&self, id: u32) -> Option<&LoopRead> {
        self.loops.iter().find(|looped| looped.id == id)
    }

    /// The expression as text, `depth` levels deep.
    pub fn show(&self, value: X, depth: u32) -> String {
        if depth == 0 {
            return format!("x{value}");
        }
        let inner = |value: X| self.show(value, depth - 1);
        match self.node(value) {
            Ex::Const(constant) => {
                if *constant > 0xffff {
                    format!("{constant:#x}")
                } else {
                    format!("{constant}")
                }
            }
            Ex::Entry(bank, register) => format!("{bank:?}{register}"),
            Ex::Counter(looped) => format!("i{looped}"),
            Ex::Carried(looped, quantity) => format!("c{looped}.{quantity}"),
            Ex::Left(looped, quantity) => format!("left{looped}.{quantity}"),
            Ex::Which(looped) => format!("which{looped}"),
            Ex::Load(mem, address) => format!(
                "ld{}{}[{}]",
                mem.bytes,
                match mem.element {
                    Element::Float => "f",
                    Element::Signed => "s",
                    Element::Unsigned => "u",
                    Element::Vector => "v",
                },
                inner(*address)
            ),
            Ex::Un(op, a) => format!("{op:?}({})", inner(*a)),
            Ex::Bin(op, a, b) => {
                format!("{op:?}({}, {})", inner(*a), inner(*b))
            }
            Ex::Select {
                condition,
                taken,
                other,
                ..
            } => format!(
                "sel({}, {}, {})",
                inner(*condition),
                inner(*taken),
                inner(*other)
            ),
            Ex::Madd {
                left,
                right,
                addend,
                ..
            } => format!(
                "madd({}, {}, {})",
                inner(*left),
                inner(*right),
                inner(*addend)
            ),
            Ex::Wide(op, operands) => format!(
                "{op:?}({})",
                operands
                    .iter()
                    .map(|&o| inner(o))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Ex::Call {
                record,
                arguments,
                slot,
            } => format!(
                "r{record}.{slot}({})",
                arguments
                    .iter()
                    .map(|&o| inner(o))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Ex::Fresh(at) => format!("fresh@{at}"),
            Ex::Reduce {
                looped,
                combiner,
                init,
                value,
            } => format!(
                "reduce{looped}<{combiner:?}>({}, {})",
                inner(*init),
                inner(*value)
            ),
            Ex::Opaque(at) => {
                if *at == u32::MAX {
                    String::from("?")
                } else {
                    format!("opaque@{at}")
                }
            }
        }
    }
}
