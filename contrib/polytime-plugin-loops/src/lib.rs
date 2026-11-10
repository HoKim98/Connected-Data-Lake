//! The loops Plugin, which establishes `BOUNDED_LOOPS` of every record whose
//! loops end in PolyASM IR.
//!
//! The rewrite half reads every record and keeps every program as it stands.
//! A transfer landing at or ahead of its own instruction returns to the head
//! of a loop, the instructions from that landing to the transfer. The return
//! counts where control enters the loop at its landing alone, every other
//! transfer inside the loop lands past its own instruction or outside the
//! loop, and the loop returns under a comparison of integers: a branch to the
//! landing at its last instruction, or a jump there behind a branch. A jump
//! there behind a copy returns under the transfer of either form that alone
//! enters the label opening its run. On every
//! path through the loop one side of the comparison, the counter, adds one odd
//! step to the value its register held at the landing, the other side, the
//! bound, holds a constant or the value its register held at the landing, and
//! a value of the counter leaves the comparison against the bound. An odd step
//! meets every value of its width, so the counter leaves within as many turns
//! as the width holds values. A comparison of two constants that leaves at
//! once counts as well. A record holds `BOUNDED_LOOPS` where the transfers
//! past the counted returns form zero cycles. The walk follows registers alone
//! and names zero machines, so one answer serves every machine, and the steps
//! of calls belong to the fuel Plugin.

#![no_std]

extern crate alloc;

use ::alloc::{collections::BTreeMap, vec, vec::Vec};
use ::core::{cell::RefCell, iter::once, slice::from_ref};

use ::polytime_core::{
    Result,
    ir::{
        Attributes, Binary, Compare, Instruction, Label, Program, Register,
        Type, Value,
    },
    machine::Capabilities,
    plugin::{Guard, Plugin},
};

/// An order of two integers: the outcomes less, equal and greater it holds
/// for, the bits that turn a signed rank into an unsigned one, and the mask
/// of the width.
type Order = ([bool; 3], u64, u64);

/// The facts the walk of a loop holds of the registers it writes, by number,
/// `None` where it holds zero facts; every other register holds the value it
/// held at the landing.
type State = BTreeMap<u32, Option<Fact>>;

/// The value the register `.0` held at the landing of the loop, or zero where
/// `.0` holds `None`, plus `.1`, wrapping at the width of the register that
/// holds the sum.
type Sum = (Option<Register>, u64);

/// The Plugin of loop bounds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoopsPlugin {
    /// Whether every loop of each record ends, by ordinal, in the program the
    /// rewrite read last.
    bounded: RefCell<Vec<bool>>,
}

/// Establishes `BOUNDED_LOOPS` of every record whose loops end.
impl Guard for LoopsPlugin {
    fn establish(&self, record: u32) -> Attributes {
        let at = usize::try_from(record).unwrap_or(usize::MAX);
        let bounded = self.bounded.borrow().get(at) == Some(&true);
        [Attributes::empty(), Attributes::BOUNDED_LOOPS][usize::from(bounded)]
    }

    fn names(&self, visit: &mut dyn FnMut(&str)) {
        visit("loops");
    }
}

/// Reads the loops of every record and keeps every program as it stands.
impl Plugin for LoopsPlugin {
    fn transform(
        &self,
        program: &mut Program,
        _offers: &[Capabilities],
    ) -> Result<()> {
        let bodies = program.records.iter().map(|each| &each.body[..]);
        *self.bounded.borrow_mut() = bodies.map(self::bounded).collect();
        Ok(())
    }
}

/// One fact the walk of a loop holds of an integer register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Fact {
    /// The register holds the sum.
    Sum(Sum),
    /// The register holds `1` where the order holds of the two sums, and `0`
    /// elsewhere.
    Flag(Order, [Sum; 2]),
}

/// Answers the fact `op`, an addition or a subtraction at the width of `ty`,
/// leaves of the facts `a` and `b`, a sum naming one register at most.
fn add(op: Binary, ty: Type, a: Option<Fact>, b: Option<Fact>) -> Option<Fact> {
    let (Some(Fact::Sum((base, x))), Some(Fact::Sum((side, y)))) = (a, b)
    else {
        return None;
    };
    let subtract = op == Binary::Sub;
    let y = if subtract { y.wrapping_neg() } else { y };
    let sum = (base.or(side), x.wrapping_add(y) & self::mask(ty));
    let named = side.is_none() || (base.is_none() && !subtract);
    named.then_some(Fact::Sum(sum))
}

/// Answers `true` where every loop of `body` ends: the transfers left past
/// the counted returns form zero cycles.
fn bounded(body: &[Instruction]) -> bool {
    let mut landings = BTreeMap::<u32, Vec<usize>>::new();
    for (at, each) in body.iter().enumerate() {
        if let Instruction::Label(Label(label)) = *each {
            landings.entry(label).or_default().push(at);
        }
    }
    let mut edges = Vec::with_capacity(body.len());
    for (at, each) in body.iter().enumerate() {
        let (labels, falls) = match each {
            Instruction::Jump(to) => (vec![to], false),
            Instruction::Branch { to, .. } => (vec![to], true),
            Instruction::Switch {
                targets, default, ..
            } => (targets.iter().chain(once(default)).collect(), false),
            Instruction::Return(_) | Instruction::Trap => (Vec::new(), false),
            _ => (Vec::new(), true),
        };
        let lands = labels.iter().filter_map(|label| landings.get(&label.0));
        let mut onward: Vec<_> = lands.flatten().copied().collect();
        onward.extend(Some(at + 1).filter(|&next| falls && next < body.len()));
        edges.push(onward);
    }
    let returns = self::pairs(&edges).filter(|&(from, to)| to <= from);
    let counted: Vec<_> = returns
        .filter(|&(from, to)| self::counted(body, &edges, to, from))
        .collect();
    for (from, to) in counted {
        edges[from].retain(|&each| each != to);
    }
    let mut entering = vec![0_usize; body.len()];
    self::pairs(&edges).for_each(|(_, to)| entering[to] += 1);
    let mut free: Vec<_> =
        (0..body.len()).filter(|&at| entering[at] == 0).collect();
    let mut left = body.len();
    while let Some(at) = free.pop() {
        left -= 1;
        for &to in &edges[at] {
            entering[to] -= 1;
            free.extend((entering[to] == 0).then_some(to));
        }
    }
    left == 0
}

/// Answers the fact the comparison `op` of the integers `a` and `b` of `ty`
/// leaves of their facts.
fn compare(
    op: Compare,
    ty: Type,
    a: Option<Fact>,
    b: Option<Fact>,
) -> Option<Fact> {
    let (Some(Fact::Sum(a)), Some(Fact::Sum(b))) = (a, b) else {
        return None;
    };
    let outcomes = match op {
        Compare::Eq => [false, true, false],
        Compare::Ne => [true, false, true],
        Compare::LtS | Compare::LtU => [true, false, false],
        Compare::GtS | Compare::GtU => [false, false, true],
        Compare::LeS | Compare::LeU => [true, true, false],
        Compare::GeS | Compare::GeU => [false, true, true],
        _ => return None,
    };
    let signed = matches!(
        op,
        Compare::LtS | Compare::GtS | Compare::LeS | Compare::GeS
    );
    let mask = self::mask(ty);
    let flip = u64::from(signed) * (mask ^ (mask >> 1));
    Some(Fact::Flag((outcomes, flip, mask), [a, b]))
}

/// Answers `true` where the return from `latch` to `landing` takes a counted
/// number of turns.
fn counted(
    body: &[Instruction],
    edges: &[Vec<usize>],
    landing: usize,
    latch: usize,
) -> bool {
    let label = |each: &Instruction| matches!(each, Instruction::Label(_));
    let stub = body[..latch].iter().rposition(label);
    let mut entering = self::pairs(edges).filter(|&(_, to)| Some(to) == stub);
    let alone = entering.next().filter(|_| entering.next().is_none());
    let entry = match (&body[latch - 1..=latch], alone) {
        ([Instruction::Move { .. }, Instruction::Jump(_)], Some((at, _))) => at,
        _ => latch,
    };
    let (condition, holds) = match (&body[entry], body[..entry].last()) {
        (Instruction::Branch { condition, .. }, _) => {
            (*condition, stub != Some(entry + 1))
        }
        (Instruction::Jump(_), Some(Instruction::Branch { condition, .. })) => {
            (*condition, false)
        }
        _ => return false,
    };
    let span = landing..=latch;
    let enters = |(from, to): (usize, usize)| {
        let inside = span.contains(&from);
        let inner = if inside { to <= from } else { to > landing };
        span.contains(&to) && inner && (from, to) != (latch, landing)
    };
    if self::pairs(edges).any(enters) {
        return false;
    }
    let mut states = vec![None; latch - landing + 1];
    states[0] = Some(State::new());
    for at in landing..latch {
        let Some(mut state) = states[at - landing].clone() else {
            continue;
        };
        self::step(&mut state, &body[at]);
        for &to in edges[at].iter().filter(|&&to| to > at && to <= latch) {
            match &mut states[to - landing] {
                Some(held) => self::join(held, &state),
                empty => *empty = Some(state.clone()),
            }
        }
    }
    let held = [latch, entry].map(|at| states[at - landing].clone());
    let [Some(state), Some(decided)] = held else {
        return false;
    };
    let (mut order, [x, y]) = match self::get(&decided, condition) {
        Some(Fact::Flag(order, sums)) => (order, sums),
        Some(Fact::Sum(sum)) => {
            let other = ([true, false, true], 0, self::mask(condition.ty));
            (other, [sum, (None, 0)])
        }
        None => return false,
    };
    if !holds {
        order.0 = order.0.map(|each| !each);
    }
    let ends = self::ends(&state, order, x, y);
    order.0.reverse();
    ends || self::ends(&state, order, y, x)
}

/// Answers `true` where the turns that hold `order` of `x` to `y` end.
///
/// Two constants end at once where they fall outside the order. Otherwise the
/// register of `x` adds an odd step to the value it held at the landing, `y`
/// holds a constant or the value its register held at the landing, and a
/// value of `x` falls outside the order against `y`.
fn ends(state: &State, order: Order, x: Sum, y: Sum) -> bool {
    let ([less, equal, greater], flip, mask) = order;
    let [a, b] = [x.1, y.1].map(|value| (value ^ flip) & mask);
    let stride = |register| match self::get(state, register) {
        Some(Fact::Sum((Some(base), step))) if base == register => Some(step),
        _ => None,
    };
    match (x.0, y.0) {
        (None, None) => !order.0[usize::from(a >= b) + usize::from(a > b)],
        (Some(counter), bound) => {
            let counts = stride(counter).is_some_and(|step| step & 1 == 1);
            let fixed = bound.is_none_or(|bound| stride(bound) == Some(0));
            let leaves = match bound {
                None => (!less && b != 0) || (!greater && b != mask),
                Some(_) => !less && !greater,
            };
            counts && fixed && (!equal || leaves)
        }
        (None, Some(_)) => false,
    }
}

/// Answers the fact `state` holds of `register`, `None` where it holds zero
/// facts.
fn get(state: &State, register: Register) -> Option<Fact> {
    let held = state.get(&register.index).copied();
    let fact = held.unwrap_or(Some(Fact::Sum((Some(register), 0))));
    fact.filter(|_| !register.ty.float())
}

/// Drops from `held` the fact of every register `other` holds apart.
fn join(held: &mut State, other: &State) {
    let numbers: Vec<_> = held.keys().chain(other.keys()).copied().collect();
    for number in numbers {
        if held.get(&number) != other.get(&number) {
            held.insert(number, None);
        }
    }
}

/// Answers the mask of the width of `ty`.
fn mask(ty: Type) -> u64 {
    u64::MAX >> (64 - 8 * ty.bytes().count())
}

/// Answers every transfer of `edges` as its instruction and its landing.
fn pairs(edges: &[Vec<usize>]) -> impl Iterator<Item = (usize, usize)> + '_ {
    let rows = edges.iter().enumerate();
    rows.flat_map(|(from, onward)| onward.iter().map(move |&to| (from, to)))
}

/// Writes into `state` the facts `instruction` leaves of the registers it
/// writes.
fn step(state: &mut State, instruction: &Instruction) {
    let get = |register: &Register| self::get(state, *register);
    let (written, fact) = match instruction {
        Instruction::Const {
            to,
            value: Value::I32(bits),
        } => (from_ref(to), Some(Fact::Sum((None, u64::from(*bits))))),
        Instruction::Const {
            to,
            value: Value::I64(bits),
        } => (from_ref(to), Some(Fact::Sum((None, *bits)))),
        Instruction::Move { to, from } => (from_ref(to), get(from)),
        Instruction::Binary {
            op: op @ (Binary::Add | Binary::Sub),
            to,
            a,
            b,
        } => (from_ref(to), self::add(*op, to.ty, get(a), get(b))),
        Instruction::Compare { op, to, a, b } => {
            (from_ref(to), self::compare(*op, a.ty, get(a), get(b)))
        }
        Instruction::Call { results, .. }
        | Instruction::CallIndirect { results, .. }
        | Instruction::Host { results, .. } => (&results[..], None),
        Instruction::Const { to, .. }
        | Instruction::Select { to, .. }
        | Instruction::Unary { to, .. }
        | Instruction::Binary { to, .. }
        | Instruction::Convert { to, .. }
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
        | Instruction::TableGrow { to, .. } => (from_ref(to), None),
        _ => return,
    };
    for each in written {
        state.insert(each.index, fact);
    }
}
