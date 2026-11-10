//! The circuit of one record: the walk that lays every run of the record over
//! one reduced ordered decision diagram, and the run of the circuit over its
//! arguments.
//!
//! The diagram holds every bit of every register as a function of the bits
//! the parameters hold on entry. Bit `j` of parameter `p` of `n` takes the
//! variable `j * n + p`, so the bits of one rank stand side by side for sums
//! and comparisons. Each input of the record sits in one state of the walk at
//! a time: the walk steps the state waiting at the lowest row first, the
//! states meeting at one row join into one, and a register a run leaves
//! unwritten holds zero.

use ::alloc::{
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};
use ::core::iter::repeat_n;

use ::polytime_core::{
    Result,
    ir::{
        Binary, Compare, Convert, Instruction, Label, Program, Record,
        Register, Type, Unary, Value,
    },
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{ShortPrimitive, SplitPrimitive},
};

use crate::consts::{FRAMES, NODES, STEPS};

/// The bits of one word, the lowest first, each a node of the diagram.
type Bits = [usize];

/// The states waiting at each row, by position.
type Pending = BTreeMap<usize, State>;

/// The words the registers of a run hold, by number.
type Registers = BTreeMap<u32, Word>;

/// The runs of one state: the node of the inputs that reach it and the words
/// of the registers.
type State = (usize, Registers);

/// The bits of one word, owned.
type Word = Vec<usize>;

/// One circuit: a reduced ordered decision diagram over the bits of the
/// parameters, and the node of each output bit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Circuit {
    /// Every node as its variable and its branches where the variable holds
    /// zero and one; nodes 0 and 1 hold zero and one.
    nodes: Vec<(usize, usize, usize)>,
    /// The node of each output bit: the bits of each result, the lowest
    /// first, then the stop bit.
    outputs: Vec<usize>,
    /// The types of the parameters.
    parameters: Vec<Type>,
    /// The types of the results.
    results: Vec<Type>,
}

impl Circuit {
    /// Answers the gates of the circuit as words: the counts of the input
    /// bits, the gates and the output bits, the wire of each output bit, then
    /// the select, clear and set wires of each gate the outputs read.
    pub(crate) fn gates(&self) -> Vec<usize> {
        let (count, mut next) = (self.parameters.len(), 2);
        let starts = self.parameters.iter().map(|&ty| {
            next += self::width(ty);
            next - self::width(ty)
        });
        let starts: Vec<usize> = starts.collect();
        let mut live = vec![false; self.nodes.len()];
        self.outputs.iter().for_each(|&node| live[node] = true);
        for node in (2..self.nodes.len()).rev() {
            if live[node] {
                let (_, low, high) = self.nodes[node];
                (live[low], live[high]) = (true, true);
            }
        }
        let mut wires: Vec<usize> = (0..self.nodes.len()).collect();
        let mut gates = Vec::new();
        for (node, &(variable, low, high)) in self.nodes.iter().enumerate() {
            // A node over the leaves 0 and 1 reads its input wire itself.
            if node > 1 && live[node] {
                wires[node] = starts[variable % count] + variable / count;
                if (low, high) != (0, 1) {
                    gates.extend([wires[node], wires[low], wires[high]]);
                    wires[node] = next + gates.len() / 3 - 1;
                }
            }
        }
        let head = [next - 2, gates.len() / 3, self.outputs.len()];
        let outputs = self.outputs.iter().map(|&node| wires[node]);
        head.into_iter().chain(outputs).chain(gates).collect()
    }

    /// Lays the circuit of `record` and of every record its calls reach, each
    /// one a record of `laid`.
    pub(crate) fn lay(
        program: &Program,
        laid: &BTreeMap<u32, Option<Self>>,
        record: u32,
    ) -> Result<Self> {
        let mut walk = Walk {
            program,
            laid,
            nodes: vec![(usize::MAX, 0, 0), (usize::MAX, 1, 1)],
            unique: BTreeMap::new(),
            memo: BTreeMap::new(),
            steps: 0,
        };
        let source = walk.source(record)?;
        let count = source.parameters.len();
        let mut inputs = Vec::with_capacity(count);
        for (p, parameter) in source.parameters.iter().enumerate() {
            let bits = 0..self::width(parameter.ty);
            inputs.push(bits.map(|j| walk.node(j * count + p, 0, 1)).collect());
        }
        let (answers, stop) = walk.record(record, inputs, 1, 1)?;
        walk.spend()?;
        Ok(Self {
            nodes: walk.nodes,
            outputs: answers.concat().into_iter().chain([stop]).collect(),
            parameters: source.parameters.iter().map(|each| each.ty).collect(),
            results: source.results.clone(),
        })
    }

    /// Runs the circuit over `arguments` and writes the values it answers into
    /// `results`, and stops with `Interrupted` where the stop bit holds one.
    pub(crate) fn run(
        &self,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        let count = self.parameters.len();
        if arguments.len() != count {
            let arrive = arguments.len();
            bail!(InvalidInput, "{count} arguments enter, and {arrive} arrive")
        }
        let bits = self.outputs.iter().map(|&output| {
            let mut node = output;
            while node > 1 {
                let (variable, low, high) = self.nodes[node];
                let word = self::bits(arguments[variable % count]);
                let set = (word >> (variable / count)) & 1 == 1;
                node = if set { high } else { low };
            }
            node == 1
        });
        let bits: Vec<bool> = bits.collect();
        let Some((false, mut rest)) = bits.split_last().map(|(&s, r)| (s, r))
        else {
            bail!(Interrupted, "the circuit stops the run")
        };
        for (answer, &ty) in results.iter_mut().zip(&self.results) {
            let (word, left) = rest.split_at(self::width(ty));
            let word = word.iter().rev();
            let word = word.fold(0, |w, &bit| (w << 1) | u64::from(bit));
            (*answer, rest) = (self::value(ty, word), left);
        }
        Ok(())
    }
}

/// The walk of the records of one program over one decision diagram.
struct Walk<'a> {
    /// The program, each record the machine closes holding its rows.
    program: &'a Program,
    /// The records the machine closes.
    laid: &'a BTreeMap<u32, Option<Circuit>>,
    /// Every node as its variable and its branches where the variable holds
    /// zero and one, the two leaves naming a variable past every other.
    nodes: Vec<(usize, usize, usize)>,
    /// The node of each variable and pair of branches.
    unique: BTreeMap<(usize, usize, usize), usize>,
    /// The node each choice of three nodes answers within one row.
    memo: BTreeMap<[usize; 3], usize>,
    /// The rows the walk steps.
    steps: usize,
}

impl<'a> Walk<'a> {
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

    /// Answers the word the integer operation `op` writes of `a` and `b`, and
    /// the node of the inputs it stops.
    fn binary(
        &mut self,
        op: Binary,
        a: &Bits,
        b: &Bits,
    ) -> Result<(Word, usize)> {
        let zero = vec![0; a.len()];
        let word = match op {
            Binary::Add => self.add(a, b, 0).0,
            Binary::Sub => {
                let flipped = self.invert(b);
                self.add(a, &flipped, 1).0
            }
            Binary::Mul => {
                (0..).zip(b).fold(zero.clone(), |sum, (by, &bit)| {
                    let moved = repeat_n(0, by).chain(a.iter().copied());
                    let moved: Word = moved.take(a.len()).collect();
                    let part = self.select(bit, &moved, &zero);
                    self.add(&sum, &part, 0).0
                })
            }
            Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU => {
                return Ok(self.divide(op, a, b));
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
            _ => bail!(Unsupported, "{op:?} lies outside this machine"),
        };
        Ok((word, 0))
    }

    /// Answers the node where the comparison `op` of the integers `a` and `b`
    /// holds.
    fn compare(&mut self, op: Compare, a: &Bits, b: &Bits) -> Result<usize> {
        let mut words = [a.to_vec(), b.to_vec()];
        let signed = [Compare::LtS, Compare::GtS, Compare::LeS, Compare::GeS];
        if signed.contains(&op) {
            // Flipping both sign bits turns the signed order into the
            // unsigned one.
            for word in &mut words {
                let top = word.len() - 1;
                word[top] = self.not(word[top]);
            }
        }
        let [a, b] = &words;
        let (node, flip) = match op {
            Compare::Eq => (self.equal(a, b), false),
            Compare::Ne => (self.equal(a, b), true),
            Compare::LtS | Compare::LtU => (self.under(a, b), false),
            Compare::GtS | Compare::GtU => (self.under(b, a), false),
            Compare::LeS | Compare::LeU => (self.under(b, a), true),
            Compare::GeS | Compare::GeU => (self.under(a, b), true),
            _ => bail!(Unsupported, "{op:?} lies outside this machine"),
        };
        Ok(self.xor(node, usize::from(flip)))
    }

    /// Answers the quotient or the remainder `op` takes of `a` by `b`, through
    /// the restoring division of the magnitudes, and the node of the inputs it
    /// stops: a zero divisor, and the quotient of the least value by -1.
    fn divide(&mut self, op: Binary, a: &Bits, b: &Bits) -> (Word, usize) {
        let top = a.len() - 1;
        let signed = matches!(op, Binary::DivS | Binary::RemS);
        let [sa, sb] = if signed { [a[top], b[top]] } else { [0, 0] };
        let (x, y) = (self.negate(sa, a), self.negate(sb, b));
        // The remainder spans one bit past the operands, and each turn
        // subtracts the divisor where the remainder holds it.
        let mut less = self.invert(&y);
        less.push(1);
        let (mut quotient, mut rest) = (vec![0; a.len()], vec![0; a.len() + 1]);
        for bit in (0..a.len()).rev() {
            rest.pop();
            rest.insert(0, x[bit]);
            let (left, fits) = self.add(&rest, &less, 1);
            quotient[bit] = fits;
            rest = self.select(fits, &left, &rest);
        }
        rest.pop();
        let set = self.any(b);
        let mut stop = self.not(set);
        let word = match op {
            Binary::DivS => {
                let (low, ones) = (self.any(&a[..top]), b.iter());
                let ones = ones.fold(1, |all, &bit| self.and(all, bit));
                let least = self.ite(low, 0, a[top]);
                let overflow = self.and(least, ones);
                stop = self.or(stop, overflow);
                let flip = self.xor(sa, sb);
                self.negate(flip, &quotient)
            }
            Binary::RemS => self.negate(sa, &rest),
            Binary::DivU => quotient,
            _ => rest,
        };
        (word, stop)
    }

    /// Answers the node where the words `a` and `b` hold equal bits.
    fn equal(&mut self, a: &Bits, b: &Bits) -> usize {
        a.iter().zip(b).fold(1, |all, (&x, &y)| {
            let differ = self.xor(x, y);
            self.ite(differ, 0, all)
        })
    }

    /// Answers the bits of `word` flipped.
    fn invert(&mut self, word: &Bits) -> Word {
        word.iter().map(|&bit| self.not(bit)).collect()
    }

    /// Answers the node that holds `then` where `flag` holds and `otherwise`
    /// elsewhere, and zero past the budget of nodes.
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

    /// Adds `state` to the state waiting at `at`, joining both into one; a
    /// register one of the two leaves unwritten holds zero on its inputs.
    fn join(&mut self, pending: &mut Pending, at: usize, state: State) {
        let (reach, registers) = state;
        if reach == 0 {
            return;
        }
        let Some((held, kept)) = pending.remove(&at) else {
            pending.insert(at, (reach, registers));
            return;
        };
        let numbers: BTreeSet<u32> =
            registers.keys().chain(kept.keys()).copied().collect();
        let joined = numbers.into_iter().map(|number| {
            let pair = [registers.get(&number), kept.get(&number)];
            let bits = pair[0].or(pair[1]).map_or(0, Vec::len);
            let [word, other] = pair.map(|each| {
                self::resize(each.cloned().unwrap_or_default(), bits)
            });
            (number, self.select(reach, &word, &other))
        });
        let joined = joined.collect();
        pending.insert(at, (self.or(reach, held), joined));
    }

    /// Answers `word`, negated where `flag` holds.
    fn negate(&mut self, flag: usize, word: &Bits) -> Word {
        let flipped = self.invert(word);
        let (negated, _) = self.add(&flipped, &vec![0; word.len()], 1);
        self.select(flag, &negated, word)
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

    /// Answers the node holding the opposite of `a`.
    fn not(&mut self, a: usize) -> usize {
        self.ite(a, 0, 1)
    }

    /// Answers the register `row` writes, the word it writes there, and the
    /// node of the inputs it stops.
    fn operation(
        &mut self,
        row: &Instruction,
        registers: &Registers,
    ) -> Result<(Register, Word, usize)> {
        let read = |register: Register| self::read(registers, register);
        let (to, word, stop) = match *row {
            Instruction::Const { to, value } => {
                (to, self::constant(self::bits(value), 64), 0)
            }
            Instruction::Move { to, from }
            | Instruction::Convert {
                op: Convert::Wrap | Convert::ExtendU | Convert::Reinterpret,
                to,
                from,
            } => (to, read(from), 0),
            Instruction::Convert {
                op: Convert::ExtendS,
                to,
                from,
            } => (to, self::extend(&read(from)), 0),
            Instruction::Select {
                to,
                condition,
                then,
                otherwise,
            } => {
                let flag = self.any(&read(condition));
                let width = self::width(to.ty);
                let [then, otherwise] = [then, otherwise]
                    .map(|each| self::resize(read(each), width));
                (to, self.select(flag, &then, &otherwise), 0)
            }
            Instruction::Unary { op, to, from } if !from.ty.float() => {
                (to, self.unary(op, &read(from))?, 0)
            }
            Instruction::Binary { op, to, a, b } if !a.ty.float() => {
                let (word, stop) = self.binary(op, &read(a), &read(b))?;
                (to, word, stop)
            }
            Instruction::Compare { op, to, a, b } if !a.ty.float() => {
                (to, vec![self.compare(op, &read(a), &read(b))?], 0)
            }
            _ => bail!(Unsupported, "{row:?} lies outside this machine"),
        };
        Ok((to, self::resize(word, self::width(to.ty)), stop))
    }

    /// Answers the node where `a` or `b` holds.
    fn or(&mut self, a: usize, b: usize) -> usize {
        self.ite(a, 1, b)
    }

    /// Walks every run of `record` in frame `depth` from the inputs `reach`
    /// holds, its parameters holding `inputs`, and answers the words it
    /// returns and the node of the inputs it stops; a frame past the frames a
    /// run spans stops every input it takes.
    fn record(
        &mut self,
        record: u32,
        inputs: Vec<Word>,
        reach: usize,
        depth: usize,
    ) -> Result<(Vec<Word>, usize)> {
        let source = self.source(record)?;
        let results = source.results.iter();
        let mut answers: Vec<Word> =
            results.map(|&ty| vec![0; self::width(ty)]).collect();
        if depth > FRAMES {
            return Ok((answers, reach));
        }
        let rows = source.body.iter().enumerate();
        let labels: BTreeMap<u32, usize> = rows
            .filter_map(|(at, row)| match *row {
                Instruction::Label(Label(label)) => Some((label, at)),
                _ => None,
            })
            .collect();
        let landing = |Label(label): Label| match labels.get(&label) {
            Some(&at) => Ok(at),
            None => Err(error!(InvalidData, "label {label} marks zero rows")),
        };
        let numbers = source.parameters.iter().map(|each| each.index);
        let (mut stop, mut pending) = (0, Pending::new());
        self.join(&mut pending, 0, (reach, numbers.zip(inputs).collect()));
        while let Some((at, (reach, mut registers))) = pending.pop_first() {
            self.spend()?;
            let (hits, rest, stopped) = match source.body.get(at) {
                Some(Instruction::Label(_)) => (Vec::new(), at + 1, 0),
                Some(Instruction::Jump(to)) => (Vec::new(), landing(*to)?, 0),
                Some(Instruction::Branch { condition, to }) => {
                    let flag = self.any(&self::read(&registers, *condition));
                    (vec![(flag, landing(*to)?)], at + 1, 0)
                }
                Some(Instruction::Switch {
                    index,
                    targets,
                    default,
                }) => {
                    let word = self::read(&registers, *index);
                    let mut hits = Vec::with_capacity(targets.len());
                    for (value, to) in (0..).zip(targets) {
                        let value = self::constant(value, word.len());
                        hits.push((self.equal(&word, &value), landing(*to)?));
                    }
                    (hits, landing(*default)?, 0)
                }
                Some(Instruction::Call {
                    record: callee,
                    arguments,
                    results,
                }) => {
                    let parameters = &self.source(*callee)?.parameters;
                    let words = arguments.iter().zip(parameters);
                    let words = words.map(|(&argument, parameter)| {
                        let word = self::read(&registers, argument);
                        self::resize(word, self::width(parameter.ty))
                    });
                    let words = words.collect();
                    let (values, stopped) =
                        self.record(*callee, words, reach, depth + 1)?;
                    for (result, value) in results.iter().zip(values) {
                        let word = self::resize(value, self::width(result.ty));
                        registers.insert(result.index, word);
                    }
                    (Vec::new(), at + 1, stopped)
                }
                Some(Instruction::Return(values)) => {
                    for (answer, &value) in answers.iter_mut().zip(values) {
                        let word = self::read(&registers, value);
                        let word = self::resize(word, answer.len());
                        *answer = self.select(reach, &word, answer);
                    }
                    continue;
                }
                Some(Instruction::Trap) => (Vec::new(), at + 1, 1),
                Some(row) => {
                    let (to, word, stopped) =
                        self.operation(row, &registers)?;
                    registers.insert(to.index, word);
                    (Vec::new(), at + 1, stopped)
                }
                None => continue,
            };
            // The runs `stopped` takes end, each landing takes the runs its
            // hit admits, in order, and the runs left over go on to `rest`.
            let ended = self.and(reach, stopped);
            stop = self.or(stop, ended);
            let mut left = self.ite(stopped, 0, reach);
            for (hit, to) in hits {
                let taken = self.and(left, hit);
                left = self.ite(hit, 0, left);
                self.join(&mut pending, to, (taken, registers.clone()));
            }
            self.join(&mut pending, rest, (left, registers));
        }
        Ok((answers, stop))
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

    /// Answers `record`, one of the records the machine closes.
    fn source(&self, record: u32) -> Result<&'a Record> {
        let found = self.program.records.get(record.to_usize());
        let Some(found) = found.filter(|_| self.laid.contains_key(&record))
        else {
            bail!(Unsupported, "record {record} lies outside this machine")
        };
        Ok(found)
    }

    /// Counts one row, and stops the walk past its budgets.
    fn spend(&mut self) -> Result<()> {
        self.steps += 1;
        if self.steps > STEPS || self.nodes.len() >= NODES {
            bail!(InvalidInput, "the walk passes its budgets")
        }
        self.memo.clear();
        Ok(())
    }

    /// Answers the node where the unsigned `a` stands below `b`, where
    /// `a - b` borrows.
    fn under(&mut self, a: &Bits, b: &Bits) -> usize {
        let flipped = self.invert(b);
        let carry = self.add(a, &flipped, 1).1;
        self.not(carry)
    }

    /// Answers the word the integer operation `op` writes of `a`.
    fn unary(&mut self, op: Unary, a: &Bits) -> Result<Word> {
        Ok(match op {
            Unary::Eqz => {
                let set = self.any(a);
                vec![self.not(set)]
            }
            Unary::Clz | Unary::Ctz | Unary::Popcnt => {
                // Each bit counts one where it holds: every set bit for
                // `Popcnt`, and for the others every bit whose run from the
                // counted end holds zero bits alone. A tree of sums adds the
                // counts in pairs.
                let (mut bits, mut run) = (a.to_vec(), 1);
                if op == Unary::Clz {
                    bits.reverse();
                }
                let ones = bits.into_iter().map(|bit| {
                    run = self.ite(bit, 0, run);
                    let one = if op == Unary::Popcnt { bit } else { run };
                    self::resize(vec![one], a.len())
                });
                let mut counts: Vec<Word> = ones.collect();
                while counts.len() > 1 {
                    let pairs = counts.chunks(2);
                    counts = pairs
                        .map(|two| self.add(&two[0], &two[1], 0).0)
                        .collect();
                }
                counts.concat()
            }
            Unary::Extend8S => self::extend(&a[..8]),
            Unary::Extend16S => self::extend(&a[..16]),
            Unary::Extend32S => self::extend(&a[..32]),
            _ => bail!(Unsupported, "{op:?} lies outside this machine"),
        })
    }

    /// Answers the node where exactly one of `a` and `b` holds.
    fn xor(&mut self, a: usize, b: usize) -> usize {
        let flipped = self.not(b);
        self.ite(a, flipped, b)
    }
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Answers the word of `width` bits holding the low bits of `value`.
fn constant(value: u64, width: usize) -> Word {
    let bits = (0..width).map(|j| (value >> j) & 1 == 1);
    bits.map(usize::from).collect()
}

/// Answers the 64 bits holding `word` and, past its top, its top bit.
fn extend(word: &Bits) -> Word {
    (0..64).map(|j| word[j.min(word.len() - 1)]).collect()
}

/// Answers the word `register` holds, zero where the run leaves it
/// unwritten.
fn read(registers: &Registers, register: Register) -> Word {
    let word = registers.get(&register.index).cloned().unwrap_or_default();
    self::resize(word, self::width(register.ty))
}

/// Answers `word` cut or widened with zero bits to `width` bits.
fn resize(mut word: Word, width: usize) -> Word {
    word.resize(width, 0);
    word
}

/// Answers the value of `ty` the low bits of `bits` hold.
fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(bits.low_half()),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(bits.low_half()),
        Type::F64 => Value::F64(bits),
    }
}

/// Answers the bits one value of `ty` spans.
fn width(ty: Type) -> usize {
    8 * usize::from(ty.bytes().count())
}
