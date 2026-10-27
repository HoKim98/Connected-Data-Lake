use alloc::{collections::BTreeMap, vec, vec::Vec};
use polyasm_format::{
    ir::{Program, Site},
    operands::OpCode,
    register::Register,
    transfer::{self, Landings, Onward},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Location { Register(usize), Slot(u16) }

#[derive(Clone, Copy, PartialEq, Eq)]
struct Affine {
    base: Option<Location>,
    offset: u64,
    width: u8,
}

impl Affine {
    fn constant(value: u64) -> Self {
        Self { base: None, offset: value, width: 64 }
    }

    fn variable(base: Location) -> Self {
        Self { base: Some(base), offset: 0, width: 64 }
    }

    fn narrow(mut self, width: u8) -> Option<Self> {
        if self.base.is_some() && self.width < width { return None; }
        self.offset &= mask(width);
        self.width = width;
        Some(self)
    }

    fn add(self, other: Self, width: u8, subtract: bool) -> Option<Self> {
        let left = self.narrow(width)?;
        let right = other.narrow(width)?;
        if left.base.is_some() && right.base.is_some() { return None; }
        if subtract && right.base.is_some() { return None; }
        Some(Self {
            base: left.base.or(right.base), width,
            offset: if subtract { left.offset.wrapping_sub(right.offset) }
                else { left.offset.wrapping_add(right.offset) } & mask(width),
        })
    }
}

fn mask(width: u8) -> u64 { u64::MAX >> (64 - width) }

#[derive(Clone)]
struct State {
    registers: [Option<Affine>; Register::WIDTH],
    slots: BTreeMap<u16, Option<Affine>>,
}

impl State {
    fn entry() -> Self {
        Self { registers: core::array::from_fn(|index|
            Some(Affine::variable(Location::Register(index)))), slots: BTreeMap::new() }
    }

    fn get(&self, location: Location) -> Option<Affine> {
        match location {
            Location::Register(index) => self.registers[index],
            Location::Slot(index) => self.slots.get(&index).copied()
                .unwrap_or_else(|| Some(Affine::variable(location))),
        }
    }

    fn join(&mut self, other: &Self) {
        for (left, right) in self.registers.iter_mut().zip(other.registers) {
            if *left != right { *left = None; }
        }
        let keys: Vec<_> = self.slots.keys().chain(other.slots.keys()).copied().collect();
        for key in keys {
            if self.get(Location::Slot(key)) != other.get(Location::Slot(key)) {
                self.slots.insert(key, None);
            }
        }
    }

    fn advance(&mut self, step: OpCode<'_>) {
        macro_rules! literal {
            ($o:ident, $value:expr) => {
                self.registers[index($o.into.register)] = Some(Affine::constant($value))
            };
        }
        macro_rules! binary {
            ($o:ident, $width:expr, $subtract:expr) => {
                self.registers[index($o.into.register)] = self.registers[index($o.lhs.register)]
                    .zip(self.registers[index($o.rhs.register)])
                    .and_then(|(left, right)| left.add(right, $width, $subtract))
            };
        }
        macro_rules! immediate {
            ($o:ident, $width:expr, $value:expr) => {
                self.registers[index($o.into.register)] = self.registers[index($o.from.register)]
                    .and_then(|left| left.add(Affine::constant($value), $width, false))
            };
        }
        match step {
            OpCode::Xmov(o) => self.registers[index(o.into.register)] = self.registers[index(o.from.register)],
            OpCode::Xzero(o) => literal!(o, 0),
            OpCode::Xone(o) => literal!(o, 1),
            OpCode::Xconst8(o) => literal!(o, o.immediate as i64 as u64),
            OpCode::Xconst16(o) => literal!(o, o.immediate as i64 as u64),
            OpCode::Xconst32(o) => literal!(o, o.immediate as i64 as u64),
            OpCode::Xconst64(o) => literal!(o, o.immediate as u64),
            OpCode::Zext32(o) => self.registers[index(o.into.register)] =
                self.registers[index(o.from.register)].and_then(|value| value.narrow(32)),
            OpCode::Xadd32(o) => binary!(o, 32, false),
            OpCode::Xadd64(o) => binary!(o, 64, false),
            OpCode::Xsub32(o) => binary!(o, 32, true),
            OpCode::Xsub64(o) => binary!(o, 64, true),
            OpCode::Xadd32U8(o) => immediate!(o, 32, u64::from(o.immediate)),
            OpCode::Xadd64U8(o) => immediate!(o, 64, u64::from(o.immediate)),
            OpCode::Xadd32U32(o) => immediate!(o, 32, u64::from(o.immediate)),
            OpCode::Xadd64U32(o) => immediate!(o, 64, u64::from(o.immediate)),
            OpCode::XSpill64(o) => { self.slots.insert(o.slot.index, self.registers[index(o.value.register)]); }
            OpCode::XRestore64(o) => self.registers[index(o.answer.register)] = self.get(Location::Slot(o.slot.index)),
            OpCode::Nop(_) | OpCode::Jump(_) | OpCode::Ret(_) => {}
            _ if transfer::branches(step.opcode()) => {}
            _ => self.registers.fill(None),
        }
    }
}

fn index(register: Register) -> usize { usize::from(register.number()) }

#[derive(Clone, Copy)]
enum Comparison { Equal, Different, Less, LessEqual, Greater, GreaterEqual }

impl Comparison {
    fn reversed(self) -> Self {
        match self {
            Self::Equal => Self::Equal, Self::Different => Self::Different,
            Self::Less => Self::Greater, Self::LessEqual => Self::GreaterEqual,
            Self::Greater => Self::Less, Self::GreaterEqual => Self::LessEqual,
        }
    }
}

fn relation(step: OpCode<'_>, state: &State) -> Option<(Affine, Affine, Comparison, u8, bool)> {
    macro_rules! pair {
        ($o:ident, $comparison:ident, $width:expr, $signed:expr) => {
            Some((state.registers[index($o.lhs.register)]?, state.registers[index($o.rhs.register)]?,
                Comparison::$comparison, $width, $signed))
        };
    }
    match step {
        OpCode::BrIfXeq32(o) => pair!(o, Equal, 32, false),
        OpCode::BrIfXeq64(o) => pair!(o, Equal, 64, false),
        OpCode::BrIfXneq32(o) => pair!(o, Different, 32, false),
        OpCode::BrIfXneq64(o) => pair!(o, Different, 64, false),
        OpCode::BrIfXult32(o) => pair!(o, Less, 32, false),
        OpCode::BrIfXult64(o) => pair!(o, Less, 64, false),
        OpCode::BrIfXugt32(o) => pair!(o, Greater, 32, false),
        OpCode::BrIfXugt64(o) => pair!(o, Greater, 64, false),
        OpCode::BrIfXulteq32(o) => pair!(o, LessEqual, 32, false),
        OpCode::BrIfXulteq64(o) => pair!(o, LessEqual, 64, false),
        OpCode::BrIfXugteq32(o) => pair!(o, GreaterEqual, 32, false),
        OpCode::BrIfXugteq64(o) => pair!(o, GreaterEqual, 64, false),
        OpCode::BrIfXslt32(o) => pair!(o, Less, 32, true),
        OpCode::BrIfXslt64(o) => pair!(o, Less, 64, true),
        OpCode::BrIfXsgt32(o) => pair!(o, Greater, 32, true),
        OpCode::BrIfXsgt64(o) => pair!(o, Greater, 64, true),
        OpCode::BrIfXslteq32(o) => pair!(o, LessEqual, 32, true),
        OpCode::BrIfXslteq64(o) => pair!(o, LessEqual, 64, true),
        OpCode::BrIfXsgteq32(o) => pair!(o, GreaterEqual, 32, true),
        OpCode::BrIfXsgteq64(o) => pair!(o, GreaterEqual, 64, true),
        _ => None,
    }
}

fn progresses(state: &State, left: Affine, right: Affine, comparison: Comparison, width: u8, signed: bool) -> bool {
    let Some(left) = left.narrow(width) else { return false; };
    let Some(right) = right.narrow(width) else { return false; };
    let Some(base) = left.base else { return false; };
    let Some(next) = state.get(base).and_then(|value| value.narrow(width)) else { return false; };
    if next.base != Some(base) || next.offset & 1 == 0 { return false; }
    if let Some(bound) = right.base {
        let Some(next) = state.get(bound).and_then(|value| value.narrow(width)) else { return false; };
        if next.base != Some(bound) || next.offset != 0 { return false; }
    }
    match comparison {
        Comparison::Equal | Comparison::Different | Comparison::Less | Comparison::Greater => true,
        Comparison::LessEqual | Comparison::GreaterEqual if right.base.is_none() => {
            let boundary = if signed { 1u64 << (width - 1) } else { 0 };
            let ranked = right.offset ^ boundary;
            match comparison {
                Comparison::LessEqual => ranked != mask(width),
                Comparison::GreaterEqual => ranked != 0,
                _ => unreachable!(),
            }
        }
        _ => false,
    }
}

fn closed(left: Affine, right: Affine, comparison: Comparison, width: u8, signed: bool) -> Option<bool> {
    if left.base.is_some() || right.base.is_some() { return None; }
    let sign = if signed { 1u64 << (width - 1) } else { 0 };
    let left = (left.offset & mask(width)) ^ sign;
    let right = (right.offset & mask(width)) ^ sign;
    Some(match comparison {
        Comparison::Equal => left == right,
        Comparison::Different => left != right,
        Comparison::Less => left < right,
        Comparison::LessEqual => left <= right,
        Comparison::Greater => left > right,
        Comparison::GreaterEqual => left >= right,
    })
}

fn counted<Ir: Program + ?Sized>(ir: &Ir, record: u32, edges: &[Vec<usize>], header: usize, latch: usize) -> Option<bool> {
    for (from, successors) in edges.iter().enumerate() {
        for &to in successors {
            if !(header..=latch).contains(&from) && (header + 1..=latch).contains(&to) { return Some(false); }
            if (header..=latch).contains(&from) && (header..=from).contains(&to)
                && (from != latch || to != header) { return Some(false); }
        }
    }
    let mut states = vec![None; latch - header + 1];
    states[0] = Some(State::entry());
    for at in header..=latch {
        let Some(mut state) = states[at - header].take() else { continue; };
        let step = ir.at(Site { record, index: u32::try_from(at).ok()? })?;
        if at == latch {
            let Some((left, right, comparison, width, signed)) = relation(step, &state) else { return Some(false); };
            return Some(closed(left, right, comparison, width, signed) == Some(false)
                || progresses(&state, left, right, comparison, width, signed)
                || progresses(&state, right, left, comparison.reversed(), width, signed));
        }
        state.advance(step);
        for &to in &edges[at] {
            if to > at && to <= latch {
                match &mut states[to - header] {
                    Some(held) => held.join(&state),
                    slot => *slot = Some(state.clone()),
                }
            }
        }
    }
    Some(false)
}

pub(super) fn bounded<Ir: Program + ?Sized>(ir: &Ir, record: u32, arms_limit: usize) -> Option<bool> {
    let length = usize::try_from(ir.length(record)).ok()?;
    let mut edges = vec![Vec::new(); length];
    for index in 0..length {
        let step = ir.at(Site { record, index: u32::try_from(index).ok()? })?;
        match step.landings() {
            Landings::None => {}
            Landings::One(target) => edges[index].push(usize::try_from(target).ok()?),
            Landings::Table(arms) => {
                if arms.len() > arms_limit { return Some(false); }
                edges[index].extend(arms.iter().flatten().map(|target| *target as usize));
            }
        }
        if transfer::onward(step.opcode()) == Onward::Continues && index + 1 < length {
            edges[index].push(index + 1);
        }
        if edges[index].iter().any(|target| *target >= length) { return Some(false); }
    }
    let mut bounded_edges = Vec::new();
    for (from, successors) in edges.iter().enumerate() {
        for &to in successors {
            if to <= from && counted(ir, record, &edges, to, from)? {
                bounded_edges.push((from, to));
            }
        }
    }
    for (from, to) in bounded_edges { edges[from].retain(|target| *target != to); }
    let mut degree = vec![0usize; length];
    for successors in &edges { for &to in successors { degree[to] += 1; } }
    let mut roots: Vec<_> = (0..length).filter(|index| degree[*index] == 0).collect();
    let mut count = 0;
    while let Some(from) = roots.pop() {
        count += 1;
        for &to in &edges[from] {
            degree[to] -= 1;
            if degree[to] == 0 { roots.push(to); }
        }
    }
    Some(count == length)
}
