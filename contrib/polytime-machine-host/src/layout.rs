//! The layout of the frame of one record: the place of each virtual
//! register, a machine register of the host or a slot of the frame, from the
//! live range of the register over the body.
//!
//! The body splits into blocks at each label and after each transfer. A
//! register lives from each definition to each use it reaches, walked back
//! block by block from the use, and from the entry of the record where a use
//! reaches the entry ahead of every definition; such a register besides the
//! parameters starts at zero. Each instruction spans four points: the landing
//! of its block, its uses, its definitions and the end of its block. The live
//! range of a register spans the least and the greatest point it lives at.
//! A linear scan over the ranges gives each range a machine register of its
//! class that zero overlapping ranges hold: a range across a call takes a
//! register the C calling convention keeps, a float range across a call
//! takes a slot, and every range the machine registers leave takes a slot of
//! the frame, each slot taken again once its range ends. A register whose one
//! definition writes a constant and whose every use that definition reaches
//! takes zero places, and each use spells the constant.

use ::alloc::{collections::BinaryHeap, vec, vec::Vec};
use ::core::{cmp::Reverse, ops::Range};

use ::polytime_core::{
    consts::PAGE,
    ir::{Binary, Compare, Convert, Instruction, Label, Register, Type},
};
use ::wasm_direct_core::primitive::ShortPrimitive;

use crate::{
    consts::{DEF, END, ENTRY, GENERAL, KEPT, USE, VECTOR},
    emit, engine,
};

/// The place of one virtual register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// The general register of the number.
    General(u8),
    /// The register `xmm` of the number.
    Vector(u8),
    /// The slot of the number in the frame.
    Slot(u32),
    /// The bits of the constant the register holds at every use.
    Known(u64),
}

/// The layout of the frame of one record.
#[derive(Debug, Default)]
pub(crate) struct Layout {
    /// The place of each register, by its number.
    places: Vec<Option<Place>>,
    /// The slots the frame spans.
    pub(crate) slots: u32,
    /// The general registers the C calling convention keeps that the record
    /// writes, which its prologue saves.
    pub(crate) saved: Vec<u8>,
    /// The registers besides the parameters that live at the entry, which
    /// start at zero.
    pub(crate) zeroed: Vec<Register>,
    /// Whether each register takes one definition and one use, by its number.
    once: Vec<bool>,
    /// Whether the landing of each label opens a trap alone, by its number.
    traps: Vec<bool>,
    /// Each selection a branch reads alone that joins two comparisons: its
    /// position and the positions of the comparisons, which the branch
    /// spells as two transfers.
    joins: Vec<(usize, usize, usize)>,
    /// Each join whose two comparisons ask whether a region of `n` bytes at
    /// the address `a`, a 32-bit integer widened with zero bits, passes the
    /// bytes `b`: its position, `a`, `b` and `n`; the branch compares `a`
    /// plus `n` with `b` alone.
    bounds: Vec<(usize, Register, Register, u64)>,
    /// Whether the comparison or the difference writing each register joins
    /// a later branch, and so writes zero code itself, by its number.
    deferred: Vec<bool>,
    /// Whether each register of `MemorySize` feeds one shift by the bits of
    /// a page alone, which reads the bytes of linear memory in its place, by
    /// its number.
    sizes: Vec<bool>,
}

/// The facts of one register over the body.
#[derive(Copy, Clone, Debug, Default)]
struct Fact {
    /// The definitions.
    defs: u32,
    /// The uses.
    uses: u32,
    /// The least point the register lives at.
    low: u32,
    /// The greatest point the register lives at.
    high: u32,
    /// Whether an integer type and a float type name the register.
    integer: bool,
    /// Whether a float type names the register.
    float: bool,
    /// The type the register holds.
    ty: Option<Type>,
    /// The bits of the constant its definition writes.
    constant: Option<u64>,
    /// Whether a definition widens a 32-bit integer into the register with
    /// zero bits.
    narrow: bool,
    /// Whether the register is a parameter.
    parameter: bool,
    /// Whether the register lives at the entry.
    entry: bool,
    /// Whether the register lives across a call.
    across: bool,
}

impl Fact {
    /// Spans `point` and names the type of `register`.
    fn touch(&mut self, register: Register, point: u32) {
        if self.ty.is_none() {
            self.low = point;
        }
        self.low = self.low.min(point);
        self.high = self.high.max(point);
        self.ty = Some(register.ty);
        self.integer |= !register.ty.float();
        self.float |= register.ty.float();
    }

    /// Spans `point`.
    fn span(&mut self, point: u32) {
        self.low = self.low.min(point);
        self.high = self.high.max(point);
    }
}

impl Layout {
    /// Lays the frame of the record over `parameters` and `body`, whose
    /// registers number below `registers` and labels below `labels`.
    pub(crate) fn lay(
        parameters: &[Register],
        body: &[Instruction],
        registers: u32,
        labels: u32,
    ) -> Self {
        let mut facts = vec![Fact::default(); registers.to_usize()];
        let mut layout = Self {
            places: vec![None; registers.to_usize()],
            once: vec![false; registers.to_usize()],
            traps: vec![false; labels.to_usize()],
            ..Self::default()
        };
        for &each in parameters {
            let fact = &mut facts[each.index.to_usize()];
            fact.touch(each, ENTRY);
            fact.defs += 1;
            fact.parameter = true;
        }
        let blocks = self::blocks(body, labels);
        let (count, mut seeds, mut defined) =
            (blocks.starts.len(), Vec::new(), Vec::new());
        let mut calling = vec![false; count];
        let mut last = vec![u32::MAX; registers.to_usize()];
        for (block, &start) in (0..).zip(&blocks.starts) {
            let end = blocks.end(block, body.len());
            for at in start..end {
                let instruction = &body[at];
                let point = self::point(at);
                let (read, written) = self::effects(instruction);
                for each in read {
                    let index = each.index.to_usize();
                    facts[index].touch(each, point + USE);
                    facts[index].uses += 1;
                    if last[index] != block {
                        seeds.push((each.index, block));
                    }
                }
                for each in written {
                    let index = each.index.to_usize();
                    facts[index].touch(each, point + DEF);
                    facts[index].defs += 1;
                    last[index] = block;
                    defined.push((each.index, block));
                }
                if let Instruction::Const { to, value } = *instruction {
                    facts[to.index.to_usize()].constant =
                        Some(engine::bits(value));
                }
                if let Instruction::Convert {
                    op: Convert::ExtendU,
                    to,
                    from,
                } = *instruction
                    && from.ty == Type::I32
                {
                    facts[to.index.to_usize()].narrow = true;
                }
                if let Instruction::Label(Label(label)) = *instruction
                    && matches!(body.get(at + 1), Some(Instruction::Trap))
                {
                    layout.traps[label.to_usize()] = true;
                }
                if self::calls(instruction) {
                    calling[block.to_usize()] = true;
                }
            }
        }
        seeds.sort_unstable();
        seeds.dedup();
        defined.sort_unstable();
        defined.dedup();
        let (mut inside, mut outside) =
            (vec![u32::MAX; count], vec![u32::MAX; count]);
        let (mut work, mut exits) = (Vec::new(), Vec::new());
        for group in seeds.chunk_by(|a, b| a.0 == b.0) {
            let register = group[0].0;
            let fact = &mut facts[register.to_usize()];
            let low = defined.partition_point(|&(r, _)| r < register);
            let high = defined.partition_point(|&(r, _)| r <= register);
            let defines = &defined[low..high];
            for &(_, block) in group {
                if inside[block.to_usize()] != register {
                    inside[block.to_usize()] = register;
                    work.push(block);
                }
            }
            while let Some(block) = work.pop() {
                let start = blocks.starts[block.to_usize()];
                fact.span(self::point(start));
                if block == 0 {
                    fact.entry = true;
                    fact.span(ENTRY);
                }
                for &before in blocks.before(block) {
                    let at = before.to_usize();
                    if outside[at] == register {
                        continue;
                    }
                    outside[at] = register;
                    if calling[at] {
                        exits.push((before, register));
                    }
                    let end = blocks.end(before, body.len());
                    fact.span(self::point(end - 1) + END);
                    let kept = defines.binary_search(&(register, before));
                    if kept.is_err() && inside[at] != register {
                        inside[at] = register;
                        work.push(before);
                    }
                }
            }
        }
        // Each block that calls walks back from the registers that live past
        // its end: a register lives across a call where it lives past the
        // call and the call writes zero answers into it.
        exits.sort_unstable();
        let mut alive = vec![0; registers.to_usize()];
        let (mut epoch, mut members) = (0, Vec::new());
        for (block, _) in (0..).zip(&calling).filter(|(_, each)| **each) {
            epoch += 1;
            members.clear();
            let low = exits.partition_point(|&(b, _)| b < block);
            let high = exits.partition_point(|&(b, _)| b <= block);
            for &(_, register) in &exits[low..high] {
                alive[register.to_usize()] = epoch;
                members.push(register);
            }
            let start = blocks.starts[block.to_usize()];
            for at in (start..blocks.end(block, body.len())).rev() {
                let (read, written) = self::effects(&body[at]);
                for each in written {
                    alive[each.index.to_usize()] = 0;
                }
                if self::calls(&body[at]) {
                    for &each in &members {
                        if alive[each.to_usize()] == epoch {
                            facts[each.to_usize()].across = true;
                        }
                    }
                }
                for each in read {
                    if alive[each.index.to_usize()] != epoch {
                        alive[each.index.to_usize()] = epoch;
                        members.push(each.index);
                    }
                }
            }
        }
        layout.deferred = vec![false; registers.to_usize()];
        layout.sizes = vec![false; registers.to_usize()];
        for (block, &start) in (0..).zip(&blocks.starts) {
            let end = blocks.end(block, body.len());
            layout.join(body, start..end, &mut facts);
        }
        let mut ranges = Vec::new();
        for (index, fact) in (0..).zip(&facts) {
            let Some(ty) = fact.ty else {
                continue;
            };
            layout.once[index.to_usize()] = fact.defs == 1 && fact.uses == 1;
            let mixed = fact.integer && fact.float;
            match fact.constant {
                Some(bits) if fact.defs == 1 && !fact.entry && !mixed => {
                    layout.places[index.to_usize()] = Some(Place::Known(bits));
                    continue;
                }
                _ => {}
            }
            if fact.entry && !fact.parameter {
                layout.zeroed.push(Register { index, ty });
            }
            let class = match (mixed, ty.float(), fact.across) {
                (true, _, _) | (false, true, true) => Class::Slot,
                (false, true, false) => Class::Vector,
                (false, false, true) => Class::Kept,
                (false, false, false) => Class::General,
            };
            ranges.push((fact.low, fact.high, index, class));
        }
        layout.scan(ranges);
        layout
    }

    /// Answers the place of `register`, a fresh slot of the frame for a
    /// register the body names nowhere.
    pub(crate) fn place(&mut self, register: Register) -> Place {
        let index = register.index.to_usize();
        if self.places.len() <= index {
            self.places.resize(index + 1, None);
        }
        if let Some(place) = self.places[index] {
            return place;
        }
        let place = Place::Slot(self.slots);
        self.slots += 1;
        self.places[index] = Some(place);
        place
    }

    /// Answers `true` where `register` takes one definition and one use.
    pub(crate) fn once(&self, register: Register) -> bool {
        self.once
            .get(register.index.to_usize())
            .copied()
            .unwrap_or(false)
    }

    /// Answers `true` where the landing of `label` opens a trap alone.
    pub(crate) fn trap(&self, label: Label) -> bool {
        self.traps.get(label.0.to_usize()).copied().unwrap_or(false)
    }

    /// Answers the positions of the two comparisons the selection at `at`
    /// joins for the branch after it.
    pub(crate) fn joined(&self, at: usize) -> Option<(usize, usize)> {
        let found = self.joins.binary_search_by_key(&at, |&(each, ..)| each);
        found.ok().map(|k| (self.joins[k].1, self.joins[k].2))
    }

    /// Answers the address, the bytes and the count of bytes of the join of
    /// a region at `at`.
    pub(crate) fn bound(&self, at: usize) -> Option<(Register, Register, u64)> {
        let found = self.bounds.binary_search_by_key(&at, |&(each, ..)| each);
        found
            .ok()
            .map(|k| (self.bounds[k].1, self.bounds[k].2, self.bounds[k].3))
    }

    /// Answers `true` where the comparison or the difference writing
    /// `register` joins a later branch.
    pub(crate) fn deferred(&self, register: Register) -> bool {
        let index = register.index.to_usize();
        self.deferred.get(index).copied().unwrap_or(false)
    }

    /// Answers `true` where `register` of `MemorySize` feeds one shift by the
    /// bits of a page alone.
    pub(crate) fn size(&self, register: Register) -> bool {
        self.sizes
            .get(register.index.to_usize())
            .copied()
            .unwrap_or(false)
    }

    /// Finds the joins and the sizes of the block `span` of `body`: a
    /// selection of a nonzero constant where its condition holds and of a
    /// second comparison elsewhere, which one branch alone reads, joins its
    /// two comparisons, each read there alone and over operands the block
    /// keeps up to the selection, whose live ranges reach the selection; and
    /// a `MemorySize` one shift by the bits of a page alone reads, with zero
    /// calls between them, takes the bytes of linear memory at the shift.
    fn join(
        &mut self,
        body: &[Instruction],
        span: Range<usize>,
        facts: &mut [Fact],
    ) {
        let page = Some(u64::from(PAGE.trailing_zeros()));
        for at in span.clone() {
            match body[at] {
                Instruction::Binary {
                    op: Binary::Shl,
                    a,
                    b,
                    ..
                } if self::once(facts, a) && self::known(facts, b) == page => {
                    if self::sized(body, span.start, at, a) {
                        self.sizes[a.index.to_usize()] = true;
                    }
                }
                Instruction::Select {
                    to,
                    condition,
                    then,
                    otherwise,
                } if self::branched(body, at, to)
                    && self::known(facts, then)
                        .is_some_and(|bits| bits != 0)
                    && [to, condition, otherwise]
                        .iter()
                        .all(|&each| self::once(facts, each)) =>
                {
                    let first = self::compared(body, span.start, at, condition);
                    let second =
                        self::compared(body, span.start, at, otherwise);
                    let (Some((first, a)), Some((second, b))) = (first, second)
                    else {
                        continue;
                    };
                    let joined = (body, span.start, [first, second]);
                    let region = self::region(joined, facts);
                    let point = self::point(at) + USE;
                    for each in a.into_iter().chain(b) {
                        let fact = &mut facts[each.index.to_usize()];
                        fact.span(point);
                        fact.uses += 1;
                    }
                    self.deferred[condition.index.to_usize()] = true;
                    self.deferred[otherwise.index.to_usize()] = true;
                    match region {
                        Some((address, bytes, n, room)) => {
                            self.deferred[room.index.to_usize()] = true;
                            self.bounds.push((at, address, bytes, n));
                        }
                        None => self.joins.push((at, first, second)),
                    }
                }
                _ => {}
            }
        }
    }

    /// Gives each range of `ranges`, its least and greatest points, its
    /// register and its class, a machine register or a slot.
    fn scan(&mut self, mut ranges: Vec<(u32, u32, u32, Class)>) {
        ranges.sort_unstable();
        let mut general = [None; GENERAL.len()];
        let mut vector = [None; VECTOR.len()];
        let mut spilled = Vec::new();
        for (low, high, index, class) in ranges {
            let range = (high, index, low);
            for each in general.iter_mut().chain(&mut vector) {
                if each.is_some_and(|(end, _, _)| end < low) {
                    *each = None;
                }
            }
            let (held, numbers, first): (&mut [_], &[u8], _) = match class {
                Class::General => (&mut general, &GENERAL, 0),
                Class::Kept => (&mut general, &GENERAL, GENERAL.len() - KEPT),
                Class::Vector => (&mut vector, &VECTOR, 0),
                Class::Slot => {
                    spilled.push((low, high, index));
                    continue;
                }
            };
            let free = (first..held.len()).find(|&k| held[k].is_none());
            let latest = (first..held.len()).max_by_key(|&k| held[k]);
            let pick = match (free, latest) {
                (Some(k), _) => Some(k),
                (None, Some(k)) => match held[k] {
                    Some((end, victim, start)) if end > high => {
                        spilled.push((start, end, victim));
                        Some(k)
                    }
                    _ => None,
                },
                (None, None) => None,
            };
            let Some(k) = pick else {
                spilled.push((low, high, index));
                continue;
            };
            held[k] = Some(range);
            let number = numbers[k];
            self.places[index.to_usize()] = Some(match class {
                Class::Vector => Place::Vector(number),
                _ => Place::General(number),
            });
        }
        spilled.sort_unstable();
        let (mut active, mut free) = (BinaryHeap::new(), Vec::new());
        for (low, high, index) in spilled {
            while let Some(&Reverse((end, slot))) = active.peek()
                && end < low
            {
                active.pop();
                free.push(slot);
            }
            let slot = free.pop().unwrap_or_else(|| {
                self.slots += 1;
                self.slots - 1
            });
            active.push(Reverse((high, slot)));
            self.places[index.to_usize()] = Some(Place::Slot(slot));
        }
        let kept = &GENERAL[GENERAL.len() - KEPT..];
        for each in self.places.iter().flatten() {
            if let &Place::General(number) = each
                && kept.contains(&number)
                && !self.saved.contains(&number)
            {
                self.saved.push(number);
            }
        }
        self.saved.sort_unstable();
    }
}

/// The class of machine register one range takes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    /// A general register.
    General,
    /// A general register the C calling convention keeps.
    Kept,
    /// A register `xmm`.
    Vector,
    /// A slot of the frame.
    Slot,
}

/// The blocks of one body.
struct Blocks {
    /// The position of the first instruction of each block.
    starts: Vec<usize>,
    /// The source block of each edge of the body, by target block.
    sources: Vec<u32>,
    /// The first edge into each block, and the count of edges past the last.
    first: Vec<usize>,
}

impl Blocks {
    /// Answers the position past the last instruction of `block` in a body of
    /// `length` instructions.
    fn end(&self, block: u32, length: usize) -> usize {
        let next = block.to_usize() + 1;
        self.starts.get(next).copied().unwrap_or(length)
    }

    /// Answers the blocks whose edges enter `block`.
    fn before(&self, block: u32) -> &[u32] {
        let at = block.to_usize();
        &self.sources[self.first[at]..self.first[at + 1]]
    }
}

/// Answers the blocks of `body`, whose labels number below `labels`.
fn blocks(body: &[Instruction], labels: u32) -> Blocks {
    let mut starts = Vec::new();
    let mut landing = vec![u32::MAX; labels.to_usize()];
    let mut cut = true;
    for (at, each) in body.iter().enumerate() {
        if cut || matches!(each, Instruction::Label(_)) {
            starts.push(at);
        }
        if let Instruction::Label(Label(label)) = *each {
            let block = u32::try_from(starts.len() - 1).unwrap_or(u32::MAX);
            landing[label.to_usize()] = block;
        }
        cut = matches!(
            each,
            Instruction::Jump(_)
                | Instruction::Branch { .. }
                | Instruction::Switch { .. }
                | Instruction::Return(_)
                | Instruction::Trap
        );
    }
    let count = u32::try_from(starts.len()).unwrap_or(u32::MAX);
    let mut edges = Vec::new();
    for block in 0..count {
        let next = block.to_usize() + 1;
        let end = starts.get(next).copied().unwrap_or(body.len());
        let mut to = |label: Label| {
            let target = landing.get(label.0.to_usize()).copied();
            if let Some(target) = target.filter(|&each| each != u32::MAX) {
                edges.push((block, target));
            }
        };
        let falls = match body[end - 1] {
            Instruction::Jump(label) => {
                to(label);
                false
            }
            Instruction::Branch { to: label, .. } => {
                to(label);
                true
            }
            Instruction::Switch {
                ref targets,
                default,
                ..
            } => {
                targets.iter().for_each(|&each| to(each));
                to(default);
                false
            }
            Instruction::Return(_) | Instruction::Trap => false,
            _ => true,
        };
        if falls && block + 1 < count {
            edges.push((block, block + 1));
        }
    }
    edges.sort_unstable_by_key(|&(_, target)| target);
    let mut first = vec![0; starts.len() + 1];
    for &(_, target) in &edges {
        first[target.to_usize() + 1] += 1;
    }
    for at in 1..first.len() {
        first[at] += first[at - 1];
    }
    let sources = edges.iter().map(|&(source, _)| source).collect();
    Blocks {
        starts,
        sources,
        first,
    }
}

/// Answers `true` where `register` takes one definition and one use.
fn once(facts: &[Fact], register: Register) -> bool {
    let fact = facts[register.index.to_usize()];
    fact.defs == 1 && fact.uses == 1
}

/// Answers the constant `register` holds at every use.
fn known(facts: &[Fact], register: Register) -> Option<u64> {
    let fact = facts[register.index.to_usize()];
    fact.constant.filter(|_| fact.defs == 1 && !fact.entry)
}

/// Answers `true` where the instruction after `at` of `body` branches on
/// `register`.
fn branched(body: &[Instruction], at: usize, register: Register) -> bool {
    matches!(
        body.get(at + 1),
        Some(&Instruction::Branch { condition, .. }) if condition == register
    )
}

/// Answers `true` where `MemorySize` writes `register` in `body[start..at]`
/// with zero calls and zero other writes of `register` up to `at`.
fn sized(
    body: &[Instruction],
    start: usize,
    at: usize,
    register: Register,
) -> bool {
    let found = (start..at).rev().find_map(|k| match body[k] {
        Instruction::MemorySize { to } if to == register => Some(true),
        ref each if self::calls(each) => Some(false),
        ref each => self::effects(each).1.contains(&register).then_some(false),
    });
    found == Some(true)
}

/// Answers the address, the bytes, the count of bytes and the difference of
/// the two comparisons at `[first, second]` of `body` where they ask whether
/// the region of that count at the address passes the bytes: `bytes <
/// address` and `bytes - address < n`, the difference written in the block
/// from `start` on and read there alone, the address a 32-bit integer
/// widened with zero bits, which `address + n` keeps below 2^64.
fn region(
    (body, start, [first, second]): (&[Instruction], usize, [usize; 2]),
    facts: &[Fact],
) -> Option<(Register, Register, u64, Register)> {
    let (
        &Instruction::Compare {
            op: Compare::LtU,
            a: bytes,
            b: address,
            ..
        },
        &Instruction::Compare {
            op: Compare::LtU,
            a: room,
            b: count,
            ..
        },
    ) = (&body[first], &body[second])
    else {
        return None;
    };
    let n = self::known(facts, count).filter(|&n| i32::try_from(n).is_ok())?;
    let single = [bytes, address]
        .iter()
        .all(|each| facts[each.index.to_usize()].defs == 1);
    let narrow = facts[address.index.to_usize()].narrow;
    let difference = Instruction::Binary {
        op: Binary::Sub,
        to: room,
        a: bytes,
        b: address,
    };
    let written = (start..second).rev().find(
        |&k| matches!(body[k], Instruction::Binary { to, .. } if to == room),
    )?;
    let holds = single && narrow && self::once(facts, room);
    (holds && body[written] == difference).then_some((address, bytes, n, room))
}

/// Answers the position of the comparison that writes `register` in
/// `body[start..at]` and its two operands, where zero instructions between
/// them write those operands or call.
fn compared(
    body: &[Instruction],
    start: usize,
    at: usize,
    register: Register,
) -> Option<(usize, [Register; 2])> {
    let found = (start..at).rev().find(|&k| {
        matches!(body[k], Instruction::Compare { to, .. } if to == register)
    })?;
    let Instruction::Compare { a, b, .. } = body[found] else {
        return None;
    };
    let kept = (found + 1..at).all(|k| {
        let (_, written) = self::effects(&body[k]);
        !self::calls(&body[k]) && !written.contains(&a) && !written.contains(&b)
    });
    kept.then_some((found, [a, b]))
}

/// Answers the registers `instruction` reads and the registers it writes.
fn effects(instruction: &Instruction) -> (Vec<Register>, Vec<Register>) {
    let (mut registers, _) = emit::names(instruction);
    let written = match *instruction {
        Instruction::Call { ref results, .. }
        | Instruction::Host { ref results, .. }
        | Instruction::CallIndirect { ref results, .. } => {
            let at = registers.len().saturating_sub(results.len());
            let written = registers.split_off(at);
            return (registers, written);
        }
        Instruction::Const { .. }
        | Instruction::GlobalGet { .. }
        | Instruction::MemorySize { .. }
        | Instruction::TableSize { .. }
        | Instruction::Move { .. }
        | Instruction::Unary { .. }
        | Instruction::Convert { .. }
        | Instruction::MemoryGrow { .. }
        | Instruction::TableGet { .. }
        | Instruction::Load { .. }
        | Instruction::Binary { .. }
        | Instruction::Compare { .. }
        | Instruction::Atomic { .. }
        | Instruction::Notify { .. }
        | Instruction::TableGrow { .. }
        | Instruction::Select { .. }
        | Instruction::Exchange { .. }
        | Instruction::Wait { .. } => 1,
        _ => 0,
    };
    let read = registers.split_off(written.min(registers.len()));
    (read, registers)
}

/// Answers `true` for an instruction that calls a record or an engine of the
/// machine, past which the registers the C calling convention clobbers hold
/// zero values.
fn calls(instruction: &Instruction) -> bool {
    matches!(
        instruction,
        Instruction::Call { .. }
            | Instruction::CallIndirect { .. }
            | Instruction::Host { .. }
            | Instruction::MemoryGrow { .. }
            | Instruction::MemoryCopy { .. }
            | Instruction::MemoryFill { .. }
    )
}

/// Answers the first point of the instruction at `at`, the landing of its
/// block.
fn point(at: usize) -> u32 {
    u32::try_from(at)
        .ok()
        .and_then(|at| at.checked_mul(4))
        .and_then(|at| at.checked_add(4))
        .unwrap_or(u32::MAX - END)
}
