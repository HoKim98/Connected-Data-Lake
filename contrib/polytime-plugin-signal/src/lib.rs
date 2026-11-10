//! The signal Plugin, which establishes the relations a caller declares
//! between the words each record takes and the words it answers.
//!
//! The words of a record are its parameters as they stand on entry, then the
//! values of the `Return` a run reaches. An equation takes the exclusive or of
//! its terms, each term one word shifted right and masked, and holds where
//! that sum equals its value. A relation holds where every return a run
//! reaches under its premises answers words that meet its conclusion, and a
//! premise binds the returns that answer every word it names.
//!
//! The rewrite half walks each declared record over the bits of its words: a
//! reduced ordered decision diagram holds every bit of every register as a
//! function of the bits the parameters hold on entry. Every run the premises
//! admit walks at once, and the runs that meet at one instruction join into
//! one state. Integer sums, products, bitwise operations, shifts, rotations,
//! counts, extensions, comparisons, selections, branches and switches follow
//! their WebAssembly meaning bit for bit; every other value a register takes,
//! such as a load, a global, a call, a float or a quotient, takes fresh bits
//! free to hold any value. A trap or the end of the body ends a run with zero
//! words answered. The walk reads PolyASM IR alone and names zero machines, so
//! one answer serves every machine.
//!
//! A record whose returns break a relation stops the rewrite with
//! `InvalidData`, and a relation the walk leaves open, past its budgets or
//! naming a record, a word or a label outside the program, stops it with
//! `InvalidInput`. The guard admits every question, and the rewrite keeps
//! every program as it stands.

#![no_std]

extern crate alloc;

mod consts;

use ::alloc::{collections::BTreeMap, vec, vec::Vec};
use ::core::iter::{once, repeat_n};

use ::polytime_core::{
    Result,
    ir::{
        Binary, Compare, Convert, Instruction, Program, Record, Register,
        Unary, Value,
    },
    machine::Capabilities,
    plugin::{Guard, Plugin},
};
use ::wasm_direct_core::error::bail;

use self::consts::{NODES, STEPS, WORDS};

/// The bits of one word, the lowest first, each a node of the diagram.
type Bits = [usize];

/// One equation: its terms, each the word, the shift right and the mask, and
/// the value the exclusive or of the terms holds.
type Equation = (Vec<(usize, usize, u64)>, u64);

/// The states waiting at each instruction, by position.
type Pending = BTreeMap<usize, State>;

/// The words the registers of a run hold, by number.
type Registers = BTreeMap<u32, Word>;

/// One relation: the premises and the conclusion.
type Relation = (Vec<Equation>, Equation);

/// The runs of one state: the node of the inputs that reach it and the words
/// of the registers.
type State = (usize, Registers);

/// The bits of one word, owned.
type Word = Vec<usize>;

/// The Plugin of signal relations.
///
/// A caller declares the relations of each record by ordinal: each relation
/// pairs its premises with its conclusion, each equation pairs its terms with
/// its value, and each term names the word, the shift right and the mask.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignalPlugin {
    /// The relations of each record, by ordinal.
    relations: BTreeMap<u32, Vec<Relation>>,
}

/// Builds the plugin over the relations a caller declares of each record.
impl From<BTreeMap<u32, Vec<Relation>>> for SignalPlugin {
    fn from(relations: BTreeMap<u32, Vec<Relation>>) -> Self {
        Self { relations }
    }
}

/// Admits every question, the rewrite holding the whole work.
impl Guard for SignalPlugin {
    fn names(&self, visit: &mut dyn FnMut(&str)) {
        visit("signal");
    }
}

/// Walks every declared relation and keeps every program as it stands.
impl Plugin for SignalPlugin {
    fn transform(
        &self,
        program: &mut Program,
        _offers: &[Capabilities],
    ) -> Result<()> {
        for (&record, relations) in &self.relations {
            let at = usize::try_from(record).ok();
            let found = at.and_then(|at| program.records.get(at));
            for (index, relation) in relations.iter().enumerate() {
                let held = found.and_then(|each| self::holds(each, relation));
                let Some(held) = held else {
                    bail!(InvalidInput, "signal {index} of {record} stays open")
                };
                if !held {
                    bail!(InvalidData, "record {record} breaks signal {index}")
                }
            }
        }
        Ok(())
    }
}

/// A reduced ordered decision diagram over the bits a record reads, node 0
/// holding false and node 1 holding true. Past its budgets every new node
/// reads as false, and `room` answers `None`.
#[derive(Default)]
struct Diagram {
    /// The slot the next word of fresh bits takes.
    fresh: usize,
    /// The node each choice of three nodes answers within one step.
    memo: BTreeMap<[usize; 3], usize>,
    /// Every node as its variable and its branches where the variable holds
    /// false and true, the two leaves naming a variable past every other.
    nodes: Vec<(usize, usize, usize)>,
    /// The node of each variable and pair of branches.
    unique: BTreeMap<(usize, usize, usize), usize>,
}

impl Diagram {
    /// Answers the sum of `a`, `b` and the bit `carry`, and the carry out of
    /// the top bit.
    fn add(&mut self, a: &Bits, b: &Bits, carry: usize) -> (Word, usize) {
        let mut sum = Vec::with_capacity(a.len());
        let carry = a.iter().zip(b).fold(carry, |carry, (&x, &y)| {
            let half = self.xor(x, y);
            sum.push(self.xor(half, carry));
            self.ite(half, carry, x)
        });
        (sum, carry)
    }

    /// Answers the node where `a` and `b` both hold.
    fn and(&mut self, a: usize, b: usize) -> usize {
        self.ite(a, b, 0)
    }

    /// Answers the node where `word` holds a bit set.
    fn any(&mut self, word: &Bits) -> usize {
        word.iter().fold(0, |held, &bit| self.or(held, bit))
    }

    /// Answers the word the integer operation `op` writes of `a` and `b`,
    /// `None` where the operation writes fresh bits.
    fn binary(&mut self, op: Binary, a: &Bits, b: &Bits) -> Option<Word> {
        let zero = vec![0; a.len()];
        Some(match op {
            Binary::Add => self.add(a, b, 0).0,
            Binary::Sub => {
                let flipped = self.invert(b);
                self.add(a, &flipped, 1).0
            }
            Binary::Mul => {
                (0..).zip(b).fold(zero.clone(), |sum, (by, &bit)| {
                    let by = self::constant(by, a.len());
                    let moved = self.shift(Binary::Shl, a, &by);
                    let part = self.select(bit, &moved, &zero);
                    self.add(&sum, &part, 0).0
                })
            }
            Binary::And | Binary::Or | Binary::Xor => {
                let pairs = a.iter().zip(b);
                let bits = pairs.map(|(&x, &y)| match op {
                    Binary::And => self.and(x, y),
                    Binary::Or => self.or(x, y),
                    _ => self.xor(x, y),
                });
                bits.collect()
            }
            Binary::Shl
            | Binary::ShrS
            | Binary::ShrU
            | Binary::Rotl
            | Binary::Rotr => self.shift(op, a, b),
            _ => return None,
        })
    }

    /// Answers the node where the comparison `op` of the integers `a` and `b`
    /// holds.
    fn compare(&mut self, op: Compare, a: &Bits, b: &Bits) -> usize {
        let mut words = [a.to_vec(), b.to_vec()];
        let signed = [Compare::LtS, Compare::GtS, Compare::LeS, Compare::GeS];
        if signed.contains(&op) {
            // Flipping both sign bits turns the signed order into the
            // unsigned one.
            for word in &mut words {
                let top = word.len() - 1;
                word[top] = self.flip(word[top]);
            }
        }
        let [a, b] = &words;
        let (node, flip) = match op {
            Compare::Eq => (self.equal(a, b), false),
            Compare::Ne => (self.equal(a, b), true),
            Compare::LtS | Compare::LtU => (self.under(a, b), false),
            Compare::GtS | Compare::GtU => (self.under(b, a), false),
            Compare::LeS | Compare::LeU => (self.under(b, a), true),
            _ => (self.under(a, b), true),
        };
        self.xor(node, usize::from(flip))
    }

    /// Adds `state` to the state waiting at `at`, joining both into one; a
    /// register the two hold at different widths, or one of them alone, takes
    /// fresh bits at its next read.
    fn enter(&mut self, pending: &mut Pending, at: usize, state: State) {
        let (reach, registers) = state;
        if reach == 0 {
            return;
        }
        let Some((held, kept)) = pending.remove(&at) else {
            pending.insert(at, (reach, registers));
            return;
        };
        let joined = registers.into_iter().filter_map(|(number, word)| {
            let other = kept.get(&number).filter(|o| o.len() == word.len())?;
            Some((number, self.select(reach, &word, other)))
        });
        let joined = joined.collect();
        pending.insert(at, (self.or(reach, held), joined));
    }

    /// Answers the node where the words `a` and `b` hold equal bits.
    fn equal(&mut self, a: &Bits, b: &Bits) -> usize {
        a.iter().zip(b).fold(1, |all, (&x, &y)| {
            let differ = self.xor(x, y);
            self.ite(differ, 0, all)
        })
    }

    /// Answers the node holding the opposite of `a`.
    fn flip(&mut self, a: usize) -> usize {
        self.ite(a, 0, 1)
    }

    /// Answers the bits of `word` flipped.
    fn invert(&mut self, word: &Bits) -> Word {
        word.iter().map(|&bit| self.flip(bit)).collect()
    }

    /// Answers the node that holds `then` where `flag` holds and `otherwise`
    /// elsewhere.
    fn ite(&mut self, flag: usize, then: usize, otherwise: usize) -> usize {
        match (flag, then, otherwise) {
            (1, ..) => return then,
            (0, ..) => return otherwise,
            (_, 1, 0) => return flag,
            _ if then == otherwise => return then,
            _ if self.nodes.len() >= NODES => return 0,
            _ => {}
        }
        let key = [flag, then, otherwise];
        if let Some(&node) = self.memo.get(&key) {
            return node;
        }
        let vars = key.map(|node| self.nodes[node].0);
        let top = vars[0].min(vars[1]).min(vars[2]);
        let [(f0, f1), (t0, t1), (o0, o1)] =
            key.map(|node| match self.nodes[node] {
                (var, low, high) if var == top => (low, high),
                _ => (node, node),
            });
        let (low, high) = (self.ite(f0, t0, o0), self.ite(f1, t1, o1));
        let node = self.node(top, low, high);
        self.memo.insert(key, node);
        node
    }

    /// Answers the node where `equation` holds of `words`, `None` where it
    /// names a word past them.
    fn meets(&mut self, words: &[Word], equation: &Equation) -> Option<usize> {
        let (mut sum, (terms, value)) = (vec![0; 64], equation);
        for &(word, shift, mask) in terms {
            let word = words.get(word)?;
            let bits = sum.iter_mut().enumerate();
            for (j, bit) in bits.filter(|(j, _)| (mask >> j) & 1 == 1) {
                let held = word.get(shift.saturating_add(j)).copied();
                *bit = self.xor(*bit, held.unwrap_or(0));
            }
        }
        Some(self.equal(&sum, &self::constant(*value, 64)))
    }

    /// Answers the node of `var` over the branches `low` and `high`.
    fn node(&mut self, var: usize, low: usize, high: usize) -> usize {
        if low == high {
            return low;
        }
        let (next, key) = (self.nodes.len(), (var, low, high));
        let node = *self.unique.entry(key).or_insert(next);
        self.nodes.extend((node == next).then_some(key));
        node
    }

    /// Answers the node where `a` or `b` holds.
    fn or(&mut self, a: usize, b: usize) -> usize {
        self.ite(a, 1, b)
    }

    /// Answers the node where every premise naming words of `words` alone
    /// holds of them.
    fn premises(&mut self, words: &[Word], premises: &[Equation]) -> usize {
        premises.iter().fold(1, |all, premise| {
            let held = self.meets(words, premise);
            held.map_or(all, |held| self.and(all, held))
        })
    }

    /// Answers the word `register` holds, fresh bits where the run holds zero
    /// words of its width there.
    fn read(&mut self, registers: &mut Registers, register: Register) -> Word {
        let width = self::width(register);
        let word = registers.entry(register.index).or_default();
        if word.len() != width {
            *word = self.word(width);
        }
        word.clone()
    }

    /// Answers `Some(())` while the diagram stays within its budgets.
    fn room(&self) -> Option<()> {
        let room = self.fresh <= WORDS && self.nodes.len() < NODES;
        room.then_some(())
    }

    /// Answers the word holding the bits of `a` where `flag` holds and those
    /// of `b` elsewhere.
    fn select(&mut self, flag: usize, a: &Bits, b: &Bits) -> Word {
        let pairs = a.iter().zip(b);
        pairs.map(|(&x, &y)| self.ite(flag, x, y)).collect()
    }

    /// Answers the word the shift or rotation `op` writes of `a` by the low
    /// bits of `b`, one stage for each bit.
    fn shift(&mut self, op: Binary, a: &Bits, b: &Bits) -> Word {
        let (width, mut word) = (a.len(), a.to_vec());
        let stages = b.iter().enumerate();
        for (k, &bit) in stages.take_while(|&(k, _)| (1 << k) < width) {
            let (by, top) = (1 << k, word[width - 1]);
            let moved = (0..width).map(|j| match op {
                Binary::Shl => j.checked_sub(by).map_or(0, |at| word[at]),
                Binary::ShrS => word.get(j + by).copied().unwrap_or(top),
                Binary::ShrU => word.get(j + by).copied().unwrap_or(0),
                Binary::Rotl => word[(j + width - by) % width],
                _ => word[(j + by) % width],
            });
            word = self.select(bit, &moved.collect::<Word>(), &word);
        }
        word
    }

    /// Writes into `registers` the word `row` writes, fresh bits where the
    /// walk holds zero meaning of the word.
    fn step(&mut self, row: &Instruction, registers: &mut Registers) {
        let (to, word) = match row {
            Instruction::Call { results, .. }
            | Instruction::CallIndirect { results, .. }
            | Instruction::Host { results, .. } => {
                for each in results {
                    registers.remove(&each.index);
                }
                return;
            }
            Instruction::Const { to, value } => {
                let bits = match *value {
                    Value::I32(bits) | Value::F32(bits) => u64::from(bits),
                    Value::I64(bits) | Value::F64(bits) => bits,
                };
                (to, Some(self::constant(bits, self::width(*to))))
            }
            Instruction::Move { to, from } => {
                (to, Some(self.read(registers, *from)))
            }
            Instruction::Select {
                to,
                condition,
                then,
                otherwise,
            } => {
                let [flag, then, otherwise] = [condition, then, otherwise]
                    .map(|each| self.read(registers, *each));
                let flag = self.any(&flag);
                (to, Some(self.select(flag, &then, &otherwise)))
            }
            Instruction::Unary { op, to, from } if !to.ty.float() => {
                let word = self.read(registers, *from);
                (to, self.unary(*op, &word, self::width(*to)))
            }
            Instruction::Binary { op, to, a, b } if !to.ty.float() => {
                let [a, b] = [a, b].map(|each| self.read(registers, *each));
                (to, self.binary(*op, &a, &b))
            }
            Instruction::Compare { op, to, a, b } if !a.ty.float() => {
                let [a, b] = [a, b].map(|each| self.read(registers, *each));
                let flag = self.compare(*op, &a, &b);
                (to, Some(self::flag(flag, self::width(*to))))
            }
            Instruction::Convert { op, to, from } => {
                let word = self.read(registers, *from);
                let signed = *op == Convert::ExtendS;
                let exact =
                    [Convert::Wrap, Convert::ExtendU, Convert::Reinterpret];
                let extended = self::extend(&word, signed, self::width(*to));
                (to, (signed || exact.contains(op)).then_some(extended))
            }
            Instruction::Unary { to, .. }
            | Instruction::Binary { to, .. }
            | Instruction::Compare { to, .. }
            | Instruction::Load { to, .. }
            | Instruction::Atomic { to, .. }
            | Instruction::Exchange { to, .. }
            | Instruction::Notify { to, .. }
            | Instruction::Wait { to, .. }
            | Instruction::GlobalGet { to, .. }
            | Instruction::MemorySize { to }
            | Instruction::MemoryGrow { to, .. }
            | Instruction::TableGet { to, .. }
            | Instruction::TableSize { to, .. }
            | Instruction::TableGrow { to, .. } => (to, None),
            _ => return,
        };
        match word {
            Some(word) => registers.insert(to.index, word),
            None => registers.remove(&to.index),
        };
    }

    /// Answers the node where the unsigned `a` stands below `b`, where
    /// `a - b` borrows.
    fn under(&mut self, a: &Bits, b: &Bits) -> usize {
        let flipped = self.invert(b);
        let carry = self.add(a, &flipped, 1).1;
        self.flip(carry)
    }

    /// Answers the word the integer operation `op` writes of `word` into a
    /// register of `width` bits, `None` where it writes fresh bits.
    fn unary(&mut self, op: Unary, word: &Bits, width: usize) -> Option<Word> {
        Some(match op {
            Unary::Eqz => {
                let set = self.any(word);
                let clear = self.flip(set);
                self::flag(clear, width)
            }
            Unary::Clz | Unary::Ctz | Unary::Popcnt => {
                // Each bit counts one where it holds: every set bit for
                // `Popcnt`, and for the others every bit whose run from the
                // counted end holds zero bits alone. A tree of sums adds the
                // counts in pairs.
                let (mut bits, mut run) = (word.to_vec(), 1);
                if op == Unary::Clz {
                    bits.reverse();
                }
                let ones = bits.into_iter().map(|bit| {
                    run = self.ite(bit, 0, run);
                    let one = if op == Unary::Popcnt { bit } else { run };
                    self::flag(one, width)
                });
                let mut counts: Vec<Word> = ones.collect();
                while counts.len() > 1 {
                    let pairs = counts.chunks(2);
                    counts = pairs
                        .map(|two| self.add(&two[0], &two[1], 0).0)
                        .collect();
                }
                counts.pop()?
            }
            Unary::Extend8S => self::extend(&word[..8], true, width),
            Unary::Extend16S => self::extend(&word[..16], true, width),
            Unary::Extend32S => self::extend(&word[..32], true, width),
            _ => return None,
        })
    }

    /// Answers a word of `width` fresh bits in the next slot: bit `j` of slot
    /// `w` takes the variable `j * WORDS + w`, so the bits of one rank stand
    /// side by side for sums and comparisons.
    fn word(&mut self, width: usize) -> Word {
        let slot = self.fresh;
        self.fresh += 1;
        let vars = (0..width).map(|j| j * WORDS + slot);
        vars.map(|var| self.node(var, 0, 1)).collect()
    }

    /// Answers the node where exactly one of `a` and `b` holds.
    fn xor(&mut self, a: usize, b: usize) -> usize {
        let flipped = self.flip(b);
        self.ite(a, flipped, b)
    }
}

/// Answers the word of `width` bits holding the low bits of `value`.
fn constant(value: u64, width: usize) -> Word {
    let bits = (0..width).map(|j| (value >> j) & 1 == 1);
    bits.map(usize::from).collect()
}

/// Answers the word of `width` bits holding `word` and, past its top, its top
/// bit where `signed` holds and zero bits elsewhere.
fn extend(word: &Bits, signed: bool, width: usize) -> Word {
    let fill = if signed { word[word.len() - 1] } else { 0 };
    (0..width).map(|j| *word.get(j).unwrap_or(&fill)).collect()
}

/// Answers the word of `width` bits holding `node` in its lowest bit and zero
/// bits above.
fn flag(node: usize, width: usize) -> Word {
    once(node).chain(repeat_n(0, width - 1)).collect()
}

/// Answers `Some(true)` where every return of `record` the premises reach
/// meets the conclusion, `Some(false)` where one return breaks it, and `None`
/// where the walk leaves the relation open.
fn holds(record: &Record, (premises, conclusion): &Relation) -> Option<bool> {
    let (parameters, rows) = (&record.parameters, &record.body);
    let mut diagram = Diagram {
        nodes: vec![(usize::MAX, 0, 0), (usize::MAX, 1, 1)],
        ..Diagram::default()
    };
    // The parameters take the first slots of words, in order.
    let words = parameters.iter().map(|each| self::width(*each));
    let inputs: Vec<_> = words.map(|width| diagram.word(width)).collect();
    let numbers = parameters.iter().map(|each| each.index);
    let registers = numbers.zip(inputs.iter().cloned()).collect();
    let reach = diagram.premises(&inputs, premises);
    let mut pending = Pending::from([(0, (reach, registers))]);
    let landing =
        |to| rows.iter().position(|row| *row == Instruction::Label(to));
    for _ in 0..STEPS {
        diagram.room()?;
        diagram.memo.clear();
        let Some((at, (reach, mut registers))) = pending.pop_first() else {
            return Some(true);
        };
        let (hits, rest) = match rows.get(at) {
            Some(Instruction::Jump(to)) => (Vec::new(), landing(*to)?),
            Some(Instruction::Branch { condition, to }) => {
                let word = diagram.read(&mut registers, *condition);
                (vec![(diagram.any(&word), landing(*to)?)], at + 1)
            }
            Some(Instruction::Switch {
                index,
                targets,
                default,
            }) => {
                let word = diagram.read(&mut registers, *index);
                let mut hits = Vec::with_capacity(targets.len());
                for (value, to) in (0..).zip(targets) {
                    let value = self::constant(value, word.len());
                    hits.push((diagram.equal(&word, &value), landing(*to)?));
                }
                (hits, landing(*default)?)
            }
            Some(Instruction::Return(values)) => {
                let mut words = inputs.clone();
                for value in values {
                    words.push(diagram.read(&mut registers, *value));
                }
                let met = diagram.premises(&words, premises);
                let held = diagram.meets(&words, conclusion)?;
                let broken = diagram.ite(held, 0, met);
                if diagram.and(reach, broken) != 0 {
                    return diagram.room().map(|()| false);
                }
                continue;
            }
            Some(Instruction::Trap) | None => continue,
            Some(row) => {
                diagram.step(row, &mut registers);
                (Vec::new(), at + 1)
            }
        };
        // Each landing takes the runs its hit admits, in order, and the runs
        // left over go on to `rest`.
        let mut left = reach;
        for (hit, to) in hits {
            let taken = diagram.and(left, hit);
            left = diagram.ite(hit, 0, left);
            diagram.enter(&mut pending, to, (taken, registers.clone()));
        }
        diagram.enter(&mut pending, rest, (left, registers));
    }
    None
}

/// Answers the bits a register spans.
fn width(register: Register) -> usize {
    8 * usize::from(register.ty.bytes().count())
}
