//! Dataflow summaries of PolyASM records for device idiom selection.
//!
//! One symbolic pass reads a record's steps as a graph of interned values.
//! Registers and frame slots carry expression nodes, each natural loop carries
//! an iteration counter, inductions become affine functions of that counter,
//! and every other loop-carried location keeps its header value. Stores keep
//! their address and value expressions. Selection reads these summaries, so
//! register choice, unrolling, remainder loops, spill traffic and scalar
//! callees leave one selection unchanged across shapes.

use std::collections::{BTreeMap, BTreeSet};

use crate::consts::compiler::native_codegen::structure::{
    CALLER_SAVED, MAX_CARRIED_ROUNDS, MAX_INLINE_DEPTH, MAX_INLINE_STEPS,
    MAX_STEPS, REGISTERS, STACK_REGISTER,
};
use polyasm_format::{
    access::{AddressFamily, Direction, Value as Moved},
    executable::{Opcode, OperandLayout, ScalarType},
    immediate::Immediate,
    ir::{Program as _, Site},
};
use polytime_core::ir::Image;
use polytime_core::portable::decode::{Function, Instruction, Program};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Id(u32);

/// The caller frame slots a specialized callee leaves: each (frame, offset)
/// with the access and the value it holds.
type Frames = BTreeMap<(u8, i64), (Mem, Id)>;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Bank {
    Int,
    Float,
}

/// A register or a frame slot, the two places a body keeps values.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Location {
    Register(Bank, u8),
    Frame(u8, i64),
}

/// The width and kind of one memory access.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Mem {
    pub(crate) bytes: u8,
    pub(crate) float: bool,
    pub(crate) signed: bool,
}

impl Mem {
    pub(crate) const BYTE: Self = Self {
        bytes: 1,
        float: false,
        signed: false,
    };
    pub(crate) const FLOAT: Self = Self {
        bytes: 4,
        float: true,
        signed: false,
    };
    pub(crate) const HALF: Self = Self {
        bytes: 2,
        float: false,
        signed: false,
    };
    pub(crate) const WORD: Self = Self {
        bytes: 4,
        float: false,
        signed: false,
    };
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Op {
    Add,
    Sub,
    Mul,
    Shl,
    ShrU,
    ShrS,
    And,
    Or,
    Xor,
    Eq,
    Ne,
    Ult,
    Ule,
    Slt,
    Sle,
    Zext,
    Sext,
    Neg,
    Not,
    FAdd,
    FSub,
    FMul,
    FDiv,
    FMax,
    FMin,
    FNeg,
    FAbs,
    FSqrt,
    FExp,
    FLog,
    FSin,
    FCos,
    FTanh,
    FErf,
    FRound,
    FPow,
    FLt,
    FLe,
    FEq,
    FNe,
    FromBits,
    ToBits,
    FromUnsigned,
    FromSigned,
    FromHalf,
    ToHalf,
    FromBrain,
    ToBrain,
    FromE4m3,
    ToE4m3,
    FromE5m2,
    ToE5m2,
}

impl Op {
    const fn commutative(self) -> bool {
        matches!(
            self,
            Self::Add
                | Self::Mul
                | Self::And
                | Self::Or
                | Self::Xor
                | Self::Eq
                | Self::Ne
                | Self::FAdd
                | Self::FMul
                | Self::FMax
                | Self::FMin
                | Self::FEq
                | Self::FNe
        )
    }
}

/// One value. Integer operations carry their width in bits; `Zext`/`Sext`
/// carry their source width in bytes; conversions carry their source width.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Node {
    Entry(Bank, u8),
    Stack(u8),
    Int(i64),
    Float(u32),
    Counter(u16),
    Header(u16, Location),
    Exit(u16, Location),
    Merge(u32),
    Opaque(u32),
    Unary(Op, u8, Id),
    Binary(Op, u8, Id, Id),
    Select(Id, Id, Id),
    Load(Mem, Id),
    /// An array element at the selected element index of one pointer argument.
    Input(u8, Mem),
    Result(u32, Bank),
}

/// An integer expression as constant plus coefficients of atoms.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Affine {
    pub(crate) terms: BTreeMap<Id, i64>,
    pub(crate) constant: i64,
}

impl Affine {
    fn atom(id: Id) -> Self {
        Self {
            terms: BTreeMap::from([(id, 1)]),
            constant: 0,
        }
    }

    fn scaled(mut self, factor: i64) -> Self {
        for coefficient in self.terms.values_mut() {
            *coefficient = coefficient.wrapping_mul(factor);
        }
        self.constant = self.constant.wrapping_mul(factor);
        self.terms.retain(|_, coefficient| *coefficient != 0);
        self
    }

    fn plus(mut self, other: Self) -> Self {
        for (atom, coefficient) in other.terms {
            *self.terms.entry(atom).or_insert(0) += coefficient;
        }
        self.constant = self.constant.wrapping_add(other.constant);
        self.terms.retain(|_, coefficient| *coefficient != 0);
        self
    }

    pub(crate) fn minus(self, other: Self) -> Self {
        self.plus(other.scaled(-1))
    }
}

#[derive(Default)]
pub(crate) struct Graph {
    nodes: Vec<Node>,
    index: BTreeMap<Node, Id>,
    merges: Vec<Vec<Id>>,
    fresh: u32,
    multiples: BTreeMap<Id, u64>,
    /// The value a header or exit atom stands for, read by pointer origins.
    standing: BTreeMap<Id, Id>,
}

impl Graph {
    pub(crate) fn node(&self, id: Id) -> &Node {
        &self.nodes[id.0 as usize]
    }

    pub(crate) fn merged(&self, index: u32) -> &[Id] {
        &self.merges[index as usize]
    }

    pub(crate) fn standing(&self, id: Id) -> Option<Id> {
        self.standing.get(&id).copied()
    }

    pub(crate) fn intern(&mut self, node: Node) -> Id {
        if let Some(&id) = self.index.get(&node) {
            return id;
        }
        let id = Id(self.nodes.len() as u32);
        self.nodes.push(node.clone());
        self.index.insert(node, id);
        id
    }

    pub(crate) fn int(&mut self, value: i64) -> Id {
        self.intern(Node::Int(value))
    }

    fn opaque(&mut self) -> Id {
        self.fresh += 1;
        let fresh = self.fresh;
        self.intern(Node::Opaque(fresh))
    }

    fn merge(&mut self, values: Vec<Id>) -> Id {
        let index = self.merges.len() as u32;
        self.merges.push(values);
        self.intern(Node::Merge(index))
    }

    pub(crate) fn constant(&self, id: Id) -> Option<i64> {
        match self.node(id) {
            Node::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub(crate) fn unary(&mut self, op: Op, width: u8, value: Id) -> Id {
        match (op, self.node(value).clone()) {
            (Op::Zext, Node::Load(mem, _) | Node::Input(_, mem))
                if !mem.float && !mem.signed && mem.bytes <= width =>
            {
                return value;
            }
            (Op::Zext, Node::Unary(Op::Zext, inner, _)) if inner <= width => {
                return value;
            }
            (Op::Zext, Node::Int(constant)) if width < 8 => {
                return self
                    .int(constant & ((1_i64 << (u32::from(width) * 8)) - 1));
            }
            (Op::FromBits, Node::Unary(Op::ToBits, inner, original))
                if inner == width =>
            {
                return original;
            }
            (Op::FNeg, Node::Unary(Op::FNeg, _, original)) => return original,
            _ => {}
        }
        self.intern(Node::Unary(op, width, value))
    }

    pub(crate) fn binary(&mut self, op: Op, width: u8, lhs: Id, rhs: Id) -> Id {
        let (left, right) = (self.constant(lhs), self.constant(rhs));
        if let (Some(x), Some(y)) = (left, right)
            && let Some(value) = fold(op, width, x, y)
        {
            return self.int(value);
        }
        let (lhs, rhs) = if op.commutative()
            && ((left.is_some() && right.is_none())
                || (left.is_none() == right.is_none() && lhs > rhs))
        {
            (rhs, lhs)
        } else {
            (lhs, rhs)
        };
        if width == 64 {
            match (op, self.constant(rhs)) {
                (
                    Op::Add
                    | Op::Sub
                    | Op::Or
                    | Op::Xor
                    | Op::Shl
                    | Op::ShrU
                    | Op::ShrS,
                    Some(0),
                )
                | (Op::Mul, Some(1))
                | (Op::And, Some(-1)) => return lhs,
                (Op::Mul | Op::And, Some(0)) => return self.int(0),
                (Op::Sub, Some(constant)) => {
                    let negated = self.int(constant.wrapping_neg());
                    return self.binary(Op::Add, 64, lhs, negated);
                }
                (Op::Shl, Some(shift)) if (0..62).contains(&shift) => {
                    let factor = self.int(1_i64 << shift);
                    return self.binary(Op::Mul, 64, lhs, factor);
                }
                (Op::Or, Some(constant))
                    if constant > 0
                        && (constant as u64) < self.multiple(lhs) =>
                {
                    return self.binary(Op::Add, 64, lhs, rhs);
                }
                (Op::Add, Some(constant)) => {
                    if let Node::Binary(Op::Add, 64, inner, offset) =
                        self.node(lhs).clone()
                        && let Some(previous) = self.constant(offset)
                    {
                        let total = self.int(previous.wrapping_add(constant));
                        return self.binary(Op::Add, 64, inner, total);
                    }
                }
                (Op::Mul, Some(constant)) => {
                    if let Node::Binary(Op::Mul, 64, inner, factor) =
                        self.node(lhs).clone()
                        && let Some(previous) = self.constant(factor)
                    {
                        let total = self.int(previous.wrapping_mul(constant));
                        return self.binary(Op::Mul, 64, inner, total);
                    }
                }
                _ => {}
            }
        }
        self.intern(Node::Binary(op, width, lhs, rhs))
    }

    pub(crate) fn select(&mut self, condition: Id, taken: Id, other: Id) -> Id {
        if taken == other {
            return taken;
        }
        match self.constant(condition) {
            Some(0) => other,
            Some(_) => taken,
            None => self.intern(Node::Select(condition, taken, other)),
        }
    }

    /// The largest power of two known to divide an integer value.
    pub(crate) fn multiple(&mut self, id: Id) -> u64 {
        if let Some(&known) = self.multiples.get(&id) {
            return known;
        }
        let known = match self.node(id).clone() {
            Node::Int(0) => u64::MAX,
            Node::Int(value) => 1_u64 << value.trailing_zeros(),
            Node::Stack(_) => 16,
            Node::Binary(Op::Add | Op::Sub | Op::Or, 64, a, b) => {
                self.multiple(a).min(self.multiple(b))
            }
            Node::Binary(Op::Mul, 64, a, b) => {
                self.multiple(a).saturating_mul(self.multiple(b))
            }
            Node::Binary(Op::And, 64, a, b) => {
                self.multiple(a).max(self.multiple(b))
            }
            Node::Select(_, a, b) => self.multiple(a).min(self.multiple(b)),
            Node::Merge(index) => {
                let values = self.merges[index as usize].clone();
                values
                    .into_iter()
                    .map(|value| self.multiple(value))
                    .min()
                    .unwrap_or(1)
            }
            _ => 1,
        };
        self.multiples.insert(id, known);
        known
    }

    pub(crate) fn affine(&self, id: Id) -> Affine {
        match self.node(id) {
            Node::Int(value) => Affine {
                terms: BTreeMap::new(),
                constant: *value,
            },
            Node::Binary(Op::Add, 64, a, b) => {
                self.affine(*a).plus(self.affine(*b))
            }
            Node::Binary(Op::Sub, 64, a, b) => {
                self.affine(*a).minus(self.affine(*b))
            }
            Node::Binary(Op::Mul, 64, a, b) => {
                match (self.constant(*a), self.constant(*b)) {
                    (_, Some(factor)) => self.affine(*a).scaled(factor),
                    (Some(factor), _) => self.affine(*b).scaled(factor),
                    _ => Affine::atom(id),
                }
            }
            _ => Affine::atom(id),
        }
    }

    /// Answers whether one value reads a given atom.
    pub(crate) fn reads(&self, id: Id, atom: Id, budget: &mut usize) -> bool {
        if id == atom {
            return true;
        }
        if *budget == 0 {
            return true;
        }
        *budget -= 1;
        match self.node(id) {
            Node::Unary(_, _, a) | Node::Load(_, a) => {
                self.reads(*a, atom, budget)
            }
            Node::Binary(_, _, a, b) => {
                self.reads(*a, atom, budget) || self.reads(*b, atom, budget)
            }
            Node::Select(c, a, b) => {
                self.reads(*c, atom, budget)
                    || self.reads(*a, atom, budget)
                    || self.reads(*b, atom, budget)
            }
            Node::Merge(index) => self.merges[*index as usize]
                .clone()
                .into_iter()
                .any(|value| self.reads(value, atom, budget)),
            _ => false,
        }
    }
}

fn fold(op: Op, width: u8, x: i64, y: i64) -> Option<i64> {
    let narrow = |value: i64| {
        if width == 32 {
            i64::from(value as u32)
        } else {
            value
        }
    };
    let (ux, uy) = (narrow(x) as u64, narrow(y) as u64);
    let signed = |value: i64| {
        if width == 32 {
            i64::from(value as i32)
        } else {
            value
        }
    };
    let bits = u32::from(width) - 1;
    Some(match op {
        Op::Add => narrow(x.wrapping_add(y)),
        Op::Sub => narrow(x.wrapping_sub(y)),
        Op::Mul => narrow(x.wrapping_mul(y)),
        Op::And => narrow(x & y),
        Op::Or => narrow(x | y),
        Op::Xor => narrow(x ^ y),
        Op::Shl => narrow(x.wrapping_shl(y as u32 & bits)),
        Op::ShrU => (ux >> (y as u32 & bits)) as i64,
        Op::ShrS => narrow(signed(x) >> (y as u32 & bits)),
        Op::Eq => i64::from(ux == uy),
        Op::Ne => i64::from(ux != uy),
        Op::Ult => i64::from(ux < uy),
        Op::Ule => i64::from(ux <= uy),
        Op::Slt => i64::from(signed(x) < signed(y)),
        Op::Sle => i64::from(signed(x) <= signed(y)),
        _ => return None,
    })
}

/// Blocks, natural loops and loop nesting of one record body.
struct Shape {
    first: u32,
    blocks: Vec<Block>,
    block_of: Vec<u32>,
    loops: Vec<LoopShape>,
    innermost: Vec<Option<u16>>,
}

struct Block {
    start: u32,
    end: u32,
    successors: Vec<u32>,
}

struct LoopShape {
    header: u32,
    blocks: BTreeSet<u32>,
    parent: Option<u16>,
}

enum Transfer {
    Next,
    Jump(u32),
    Branch(u32),
    Stop,
}

fn transfer(step: &Instruction, first: u32, count: u32) -> Option<Transfer> {
    let target = || {
        step.target_index
            .and_then(|target| target.checked_sub(first))
            .filter(|&target| target < count)
    };
    Some(match step.opcode {
        Opcode::Ret | Opcode::Trap => Transfer::Stop,
        Opcode::Jump => Transfer::Jump(target()?),
        Opcode::BrTable32 | Opcode::CallIndirect => return None,
        opcode => match opcode.operand_layout() {
            OperandLayout::RegisterTarget
            | OperandLayout::TwoRegistersTarget
            | OperandLayout::RegisterImmediate8Target
            | OperandLayout::RegisterImmediate32Target => {
                Transfer::Branch(target()?)
            }
            OperandLayout::SteppedTarget | OperandLayout::JumpTable => {
                return None;
            }
            _ => Transfer::Next,
        },
    })
}

impl Shape {
    fn read(program: &Program, function: &Function) -> Option<Self> {
        let (first, count) = (function.first, function.count);
        if count == 0 {
            return None;
        }
        let mut leaders = BTreeSet::from([0_u32]);
        for local in 0..count {
            match transfer(program.at(first + local)?, first, count)? {
                Transfer::Next => {}
                Transfer::Jump(target) | Transfer::Branch(target) => {
                    leaders.insert(target);
                    leaders.insert(local + 1);
                }
                Transfer::Stop => {
                    leaders.insert(local + 1);
                }
            }
        }
        let starts = leaders
            .into_iter()
            .filter(|&start| start < count)
            .collect::<Vec<_>>();
        let mut block_of = vec![0_u32; count as usize];
        let mut blocks = Vec::with_capacity(starts.len());
        for (ordinal, &start) in starts.iter().enumerate() {
            let end = starts.get(ordinal + 1).copied().unwrap_or(count);
            for local in start..end {
                block_of[local as usize] = ordinal as u32;
            }
            blocks.push(Block {
                start,
                end,
                successors: Vec::new(),
            });
        }
        for block in &mut blocks {
            let last = block.end - 1;
            let next = block.end;
            let successors =
                match transfer(program.at(first + last)?, first, count)? {
                    Transfer::Next => {
                        if next < count {
                            vec![block_of[next as usize]]
                        } else {
                            vec![]
                        }
                    }
                    Transfer::Jump(target) => vec![block_of[target as usize]],
                    Transfer::Branch(target) => {
                        if next >= count {
                            return None;
                        }
                        vec![block_of[target as usize], block_of[next as usize]]
                    }
                    Transfer::Stop => vec![],
                };
            block.successors = successors;
        }
        let loops = natural_loops(&blocks)?;
        let mut innermost = vec![None; blocks.len()];
        for (block, slot) in innermost.iter_mut().enumerate() {
            *slot = loops
                .iter()
                .enumerate()
                .filter(|(_, shape)| shape.blocks.contains(&(block as u32)))
                .min_by_key(|(_, shape)| shape.blocks.len())
                .map(|(ordinal, _)| ordinal as u16);
        }
        Some(Self {
            first,
            blocks,
            block_of,
            loops,
            innermost,
        })
    }

    /// The node standing for one block inside a region: the block itself or
    /// the header of the child loop holding it.
    fn node_of(&self, region: Option<u16>, block: u32) -> Option<u32> {
        let mut current = self.innermost[block as usize];
        if current == region {
            return Some(block);
        }
        while let Some(ordinal) = current {
            let parent = self.loops[ordinal as usize].parent;
            if parent == region {
                return Some(self.loops[ordinal as usize].header);
            }
            current = parent;
        }
        None
    }

    fn child_at(&self, region: Option<u16>, node: u32) -> Option<u16> {
        match self.innermost[node as usize] {
            current if current == region => None,
            _ => self
                .loops
                .iter()
                .position(|shape| {
                    shape.header == node && shape.parent == region
                })
                .map(|ordinal| ordinal as u16),
        }
    }

    fn node_successors(&self, region: Option<u16>, node: u32) -> Vec<u32> {
        match self.child_at(region, node) {
            None => self.blocks[node as usize].successors.clone(),
            Some(child) => {
                let blocks = &self.loops[child as usize].blocks;
                blocks
                    .iter()
                    .flat_map(|&block| {
                        self.blocks[block as usize]
                            .successors
                            .iter()
                            .copied()
                            .filter(|target| !blocks.contains(target))
                    })
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            }
        }
    }

    fn order(&self, region: Option<u16>, start: u32) -> Vec<u32> {
        let mut seen = BTreeSet::from([start]);
        let mut post = Vec::new();
        let mut stack = vec![(start, 0_usize)];
        while let Some((node, cursor)) = stack.pop() {
            let successors = self.node_successors(region, node);
            if let Some(&target) = successors.get(cursor) {
                stack.push((node, cursor + 1));
                if region.is_some() && target == start {
                    continue;
                }
                if let Some(next) = self.node_of(region, target)
                    && seen.insert(next)
                {
                    stack.push((next, 0));
                }
            } else {
                post.push(node);
            }
        }
        post.reverse();
        post
    }
}

fn natural_loops(blocks: &[Block]) -> Option<Vec<LoopShape>> {
    let mut predecessors = vec![Vec::new(); blocks.len()];
    for (source, block) in blocks.iter().enumerate() {
        for &target in &block.successors {
            predecessors[target as usize].push(source as u32);
        }
    }
    let mut colour = vec![0_u8; blocks.len()];
    let mut latches: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut stack = vec![(0_u32, 0_usize)];
    colour[0] = 1;
    while let Some((node, cursor)) = stack.pop() {
        if let Some(&target) = blocks[node as usize].successors.get(cursor) {
            stack.push((node, cursor + 1));
            match colour[target as usize] {
                0 => {
                    colour[target as usize] = 1;
                    stack.push((target, 0));
                }
                1 => latches.entry(target).or_default().push(node),
                _ => {}
            }
        } else {
            colour[node as usize] = 2;
        }
    }
    let mut loops = Vec::new();
    for (header, sources) in latches {
        let mut body = BTreeSet::from([header]);
        let mut work = sources;
        while let Some(block) = work.pop() {
            if body.insert(block) {
                work.extend(predecessors[block as usize].iter().copied());
            }
        }
        for &block in &body {
            if block == header {
                continue;
            }
            if predecessors[block as usize]
                .iter()
                .any(|source| !body.contains(source))
            {
                return None;
            }
        }
        loops.push(LoopShape {
            header,
            blocks: body,
            parent: None,
        });
    }
    if loops.len() > usize::from(u16::MAX) {
        return None;
    }
    for ordinal in 0..loops.len() {
        loops[ordinal].parent = (0..loops.len())
            .filter(|&other| {
                other != ordinal
                    && loops[other].blocks.len() > loops[ordinal].blocks.len()
                    && loops[other].blocks.is_superset(&loops[ordinal].blocks)
            })
            .min_by_key(|&other| loops[other].blocks.len())
            .map(|other| other as u16);
    }
    Some(loops)
}

#[derive(Clone, PartialEq, Eq)]
struct State {
    int: [Id; REGISTERS],
    float: [Id; REGISTERS],
    frame: BTreeMap<(u8, i64), (Mem, Id)>,
}

impl State {
    fn entry(graph: &mut Graph) -> Self {
        let mut int = [Id(0); REGISTERS];
        let mut float = [Id(0); REGISTERS];
        for register in 0..REGISTERS {
            int[register] =
                graph.intern(Node::Entry(Bank::Int, register as u8));
            float[register] =
                graph.intern(Node::Entry(Bank::Float, register as u8));
        }
        int[STACK_REGISTER] = graph.intern(Node::Stack(0));
        Self {
            int,
            float,
            frame: BTreeMap::new(),
        }
    }

    fn get(&self, location: Location) -> Option<(Mem, Id)> {
        match location {
            Location::Register(Bank::Int, register) => {
                Some((Mem::WORD, self.int[usize::from(register)]))
            }
            Location::Register(Bank::Float, register) => {
                Some((Mem::FLOAT, self.float[usize::from(register)]))
            }
            Location::Frame(depth, offset) => {
                self.frame.get(&(depth, offset)).copied()
            }
        }
    }

    fn set(&mut self, location: Location, mem: Mem, value: Id) {
        match location {
            Location::Register(Bank::Int, register) => {
                self.int[usize::from(register)] = value
            }
            Location::Register(Bank::Float, register) => {
                self.float[usize::from(register)] = value
            }
            Location::Frame(depth, offset) => {
                self.frame.insert((depth, offset), (mem, value));
            }
        }
    }

    fn locations(&self) -> Vec<Location> {
        (0..REGISTERS as u8)
            .flat_map(|register| {
                [
                    Location::Register(Bank::Int, register),
                    Location::Register(Bank::Float, register),
                ]
            })
            .chain(
                self.frame
                    .keys()
                    .map(|&(depth, offset)| Location::Frame(depth, offset)),
            )
            .collect()
    }
}

/// Loop facts after the final symbolic pass over the loop body.
#[derive(Clone, Debug)]
pub(crate) struct LoopFacts {
    pub(crate) parent: Option<u16>,
    pub(crate) counter: Id,
    pub(crate) inductions: Vec<(Location, Id, i64)>,
    pub(crate) carried: Vec<Carried>,
    /// Values that are nonzero on an edge that leaves the loop.
    pub(crate) exits: Vec<Id>,
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct Carried {
    pub(crate) location: Location,
    pub(crate) initial: Id,
    pub(crate) header: Id,
    pub(crate) latch: Id,
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct StoreFact {
    pub(crate) nest: Option<u16>,
    /// The store runs on every iteration of its innermost loop.
    pub(crate) every: bool,
    pub(crate) mem: Mem,
    pub(crate) address: Id,
    pub(crate) value: Id,
    block: u32,
}

/// One counted byte run a record copies or fills.
#[derive(Copy, Clone, Debug)]
pub(crate) struct RunFact {
    pub(crate) nest: Option<u16>,
    pub(crate) destination: Id,
    /// The source address of a copy; `None` marks a fill.
    pub(crate) source: Option<Id>,
    /// The byte a fill writes; `None` marks a copy.
    pub(crate) byte: Option<Id>,
    pub(crate) bytes: Id,
}

/// One kept call with its argument values in parameter order per bank.
#[derive(Clone, Debug)]
pub(crate) struct CallFact {
    pub(crate) callee: u32,
    pub(crate) nest: Option<u16>,
    pub(crate) integers: Vec<Id>,
    pub(crate) floats: Vec<Id>,
}

pub(crate) struct Summary {
    pub(crate) integer_parameters: u8,
    pub(crate) float_parameters: u8,
    pub(crate) returns: Vec<ScalarType>,
    pub(crate) graph: Graph,
    pub(crate) loops: Vec<LoopFacts>,
    pub(crate) stores: Vec<StoreFact>,
    /// Callees kept as calls, each by record.
    pub(crate) calls: Vec<u32>,
    /// Kept calls with their arguments, in call order.
    pub(crate) call_facts: Vec<CallFact>,
    /// Byte runs, read only by [`summarize_runs`].
    pub(crate) runs: Vec<RunFact>,
    pub(crate) result: Option<Id>,
}

/// How a body runs: as the summarized record, as a loop-free scalar callee
/// that keeps its effects in its own frame, or as a callee specialized to
/// the argument values of one call site.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Mode {
    Top,
    Pure,
    Inline,
}

struct Activation<'s> {
    record: u32,
    shape: &'s Shape,
    depth: u8,
    mode: Mode,
    /// Summary ordinal of this body's first loop.
    loop_base: u16,
    /// The caller loop around this body's call site.
    enclosing: Option<u16>,
    returns: Vec<State>,
}

impl Activation<'_> {
    fn global(&self, local: u16) -> u16 {
        self.loop_base + local
    }

    fn nest(&self, block: u32) -> Option<u16> {
        self.shape.innermost[block as usize]
            .map(|local| self.global(local))
            .or(self.enclosing)
    }
}

struct RegionOut {
    latches: Vec<(State, BTreeSet<u32>)>,
    exits: Vec<(u32, State, Option<Id>)>,
}

struct Executor<'p> {
    program: &'p Program,
    graph: Graph,
    loops: Vec<Option<LoopFacts>>,
    stores: Vec<StoreFact>,
    calls: Vec<u32>,
    call_facts: Vec<CallFact>,
    /// Present: copies and fills become run facts. Absent: a copy ends the
    /// read.
    runs: Option<Vec<RunFact>>,
}

fn bank(ty: ScalarType) -> Option<Bank> {
    match ty {
        ScalarType::I8
        | ScalarType::I16
        | ScalarType::I32
        | ScalarType::I64 => Some(Bank::Int),
        ScalarType::F32 | ScalarType::F64 => Some(Bank::Float),
        _ => None,
    }
}

fn register(step: &Instruction, slot: usize) -> Option<usize> {
    step.regs[slot]
        .map(|register| usize::from(register.number()))
        .filter(|&register| register < REGISTERS)
}

fn immediate(step: &Instruction) -> i64 {
    let signed = matches!(step.opcode.immediate(), Some(Immediate::Signed));
    match step.opcode.operand_layout() {
        OperandLayout::TwoRegistersU32
        | OperandLayout::RegisterImmediate32Target => {
            if signed {
                i64::from(step.aux as i32)
            } else {
                i64::from(step.aux)
            }
        }
        OperandLayout::RegisterImmediate8Target => {
            if signed {
                i64::from(step.aux as u8 as i8)
            } else {
                i64::from(step.aux & 0xff)
            }
        }
        OperandLayout::PackedU6 => i64::from(step.aux),
        _ => step.immediate,
    }
}

enum Form {
    Registers,
    Immediate,
}

fn integer_operation(opcode: Opcode) -> Option<(Op, u8, Form)> {
    use Form::{Immediate as I, Registers as R};
    use Opcode as O;
    Some(match opcode {
        O::Xadd32 => (Op::Add, 32, R),
        O::Xadd64 => (Op::Add, 64, R),
        O::Xsub32 => (Op::Sub, 32, R),
        O::Xsub64 => (Op::Sub, 64, R),
        O::XMul32 => (Op::Mul, 32, R),
        O::XMul64 => (Op::Mul, 64, R),
        O::Xshl32 => (Op::Shl, 32, R),
        O::Xshl64 => (Op::Shl, 64, R),
        O::Xshr32S => (Op::ShrS, 32, R),
        O::Xshr32U => (Op::ShrU, 32, R),
        O::Xshr64S => (Op::ShrS, 64, R),
        O::Xshr64U => (Op::ShrU, 64, R),
        O::XBand32 => (Op::And, 32, R),
        O::XBand64 => (Op::And, 64, R),
        O::XBor32 => (Op::Or, 32, R),
        O::XBor64 => (Op::Or, 64, R),
        O::XBxor32 => (Op::Xor, 32, R),
        O::XBxor64 => (Op::Xor, 64, R),
        O::Xeq64 => (Op::Eq, 64, R),
        O::Xneq64 => (Op::Ne, 64, R),
        O::Xslt64 => (Op::Slt, 64, R),
        O::Xslteq64 => (Op::Sle, 64, R),
        O::Xult64 => (Op::Ult, 64, R),
        O::Xulteq64 => (Op::Ule, 64, R),
        O::Xeq32 => (Op::Eq, 32, R),
        O::Xneq32 => (Op::Ne, 32, R),
        O::Xslt32 => (Op::Slt, 32, R),
        O::Xslteq32 => (Op::Sle, 32, R),
        O::Xult32 => (Op::Ult, 32, R),
        O::Xulteq32 => (Op::Ule, 32, R),
        O::Xadd32U8 | O::Xadd32U32 => (Op::Add, 32, I),
        O::Xadd64U8 | O::Xadd64U32 => (Op::Add, 64, I),
        O::Xsub32U8 | O::Xsub32U32 => (Op::Sub, 32, I),
        O::Xsub64U8 | O::Xsub64U32 => (Op::Sub, 64, I),
        O::Xmul32S8 | O::Xmul32S32 => (Op::Mul, 32, I),
        O::Xmul64S8 | O::Xmul64S32 => (Op::Mul, 64, I),
        O::Xshl32U6 => (Op::Shl, 32, I),
        O::Xshl64U6 => (Op::Shl, 64, I),
        O::Xshr32SU6 => (Op::ShrS, 32, I),
        O::Xshr32UU6 => (Op::ShrU, 32, I),
        O::Xshr64SU6 => (Op::ShrS, 64, I),
        O::Xshr64UU6 => (Op::ShrU, 64, I),
        O::Xband32S8 | O::Xband32S32 => (Op::And, 32, I),
        O::Xband64S8 | O::Xband64S32 => (Op::And, 64, I),
        O::Xbor32S8 | O::Xbor32S32 => (Op::Or, 32, I),
        O::Xbor64S8 | O::Xbor64S32 => (Op::Or, 64, I),
        O::Xbxor32S8 | O::Xbxor32S32 => (Op::Xor, 32, I),
        O::Xbxor64S8 | O::Xbxor64S32 => (Op::Xor, 64, I),
        _ => return None,
    })
}

/// Comparison, width and operand swap of one conditional branch.
fn branch_comparison(opcode: Opcode) -> Option<(Op, u8, bool)> {
    use Opcode as O;
    Some(match opcode {
        O::BrIfXeq32 | O::BrIfXeq32I8 | O::BrIfXeq32I32 => (Op::Eq, 32, false),
        O::BrIfXneq32 | O::BrIfXneq32I8 | O::BrIfXneq32I32 => {
            (Op::Ne, 32, false)
        }
        O::BrIfXslt32 | O::BrIfXslt32I8 | O::BrIfXslt32I32 => {
            (Op::Slt, 32, false)
        }
        O::BrIfXslteq32 | O::BrIfXslteq32I8 | O::BrIfXslteq32I32 => {
            (Op::Sle, 32, false)
        }
        O::BrIfXsgt32I8 | O::BrIfXsgt32I32 => (Op::Slt, 32, true),
        O::BrIfXsgteq32I8 | O::BrIfXsgteq32I32 => (Op::Sle, 32, true),
        O::BrIfXult32 | O::BrIfXult32U8 | O::BrIfXult32U32 => {
            (Op::Ult, 32, false)
        }
        O::BrIfXulteq32 | O::BrIfXulteq32U8 | O::BrIfXulteq32U32 => {
            (Op::Ule, 32, false)
        }
        O::BrIfXugt32U8 | O::BrIfXugt32U32 => (Op::Ult, 32, true),
        O::BrIfXugteq32U8 | O::BrIfXugteq32U32 => (Op::Ule, 32, true),
        O::BrIfXeq64 | O::BrIfXeq64I8 | O::BrIfXeq64I32 => (Op::Eq, 64, false),
        O::BrIfXneq64 | O::BrIfXneq64I8 | O::BrIfXneq64I32 => {
            (Op::Ne, 64, false)
        }
        O::BrIfXslt64 | O::BrIfXslt64I8 | O::BrIfXslt64I32 => {
            (Op::Slt, 64, false)
        }
        O::BrIfXslteq64 | O::BrIfXslteq64I8 | O::BrIfXslteq64I32 => {
            (Op::Sle, 64, false)
        }
        O::BrIfXsgt64I8 | O::BrIfXsgt64I32 => (Op::Slt, 64, true),
        O::BrIfXsgteq64I8 | O::BrIfXsgteq64I32 => (Op::Sle, 64, true),
        O::BrIfXult64 | O::BrIfXult64U8 | O::BrIfXult64U32 => {
            (Op::Ult, 64, false)
        }
        O::BrIfXulteq64 | O::BrIfXulteq64U8 | O::BrIfXulteq64U32 => {
            (Op::Ule, 64, false)
        }
        O::BrIfXugt64U8 | O::BrIfXugt64U32 => (Op::Ult, 64, true),
        O::BrIfXugteq64U8 | O::BrIfXugteq64U32 => (Op::Ule, 64, true),
        _ => return None,
    })
}

impl<'p> Executor<'p> {
    fn mark(&self) -> [usize; 4] {
        [
            self.stores.len(),
            self.calls.len(),
            self.call_facts.len(),
            self.runs.as_ref().map_or(0, Vec::len),
        ]
    }

    fn rewind(&mut self, mark: [usize; 4]) {
        self.stores.truncate(mark[0]);
        self.calls.truncate(mark[1]);
        self.call_facts.truncate(mark[2]);
        if let Some(runs) = &mut self.runs {
            runs.truncate(mark[3]);
        }
    }

    fn merge_states(&mut self, mut states: Vec<State>) -> Option<State> {
        let mut merged = states.pop()?;
        if states.is_empty() {
            return Some(merged);
        }
        for register in 0..REGISTERS {
            for bank in [Bank::Int, Bank::Float] {
                let pick = |state: &State| match bank {
                    Bank::Int => state.int[register],
                    Bank::Float => state.float[register],
                };
                let first = pick(&merged);
                if states.iter().all(|state| pick(state) == first) {
                    continue;
                }
                let mut values = vec![first];
                values.extend(states.iter().map(pick));
                let value = self.graph.merge(values);
                match bank {
                    Bank::Int => merged.int[register] = value,
                    Bank::Float => merged.float[register] = value,
                }
            }
        }
        let keys = merged.frame.keys().copied().collect::<Vec<_>>();
        for key in keys {
            let (mut mem, mut first) = merged.frame[&key];
            if !mem.float
                && states.iter().any(|state| {
                    state.frame.get(&key).is_some_and(|(other, _)| {
                        other.float && other.bytes == mem.bytes
                    })
                })
                && let Some(value) = self.reinterpret(
                    mem,
                    first,
                    Mem {
                        float: true,
                        signed: false,
                        ..mem
                    },
                )
            {
                mem = Mem {
                    float: true,
                    signed: false,
                    ..mem
                };
                first = value;
            }
            let mut values = vec![first];
            let mut kept = true;
            for state in &states {
                match state.frame.get(&key) {
                    Some(&(other, value)) if other == mem => values.push(value),
                    Some(&(other, value)) => {
                        match self.reinterpret(other, value, mem) {
                            Some(value) => values.push(value),
                            None => {
                                kept = false;
                                break;
                            }
                        }
                    }
                    _ => {
                        kept = false;
                        break;
                    }
                }
            }
            if !kept {
                merged.frame.remove(&key);
                continue;
            }
            if values.iter().any(|&value| value != first) {
                let value = self.graph.merge(values);
                merged.frame.insert(key, (mem, value));
            }
        }
        Some(merged)
    }

    /// One stored constant read at the other register file of equal width.
    fn reinterpret(&mut self, stored: Mem, value: Id, read: Mem) -> Option<Id> {
        if stored == read {
            return Some(value);
        }
        if stored.bytes != read.bytes {
            return None;
        }
        let bits = match *self.graph.node(value) {
            Node::Int(bits) => bits,
            Node::Float(bits) => i64::from(bits),
            _ => return None,
        };
        Some(if read.float {
            self.graph.intern(Node::Float(bits as u32))
        } else {
            self.graph.int(bits)
        })
    }

    fn frame_slot(&self, address: Id) -> Option<(u8, i64)> {
        let affine = self.graph.affine(address);
        let mut terms = affine.terms.iter();
        let (&atom, &coefficient) = terms.next()?;
        if terms.next().is_some() || coefficient != 1 {
            return None;
        }
        match self.graph.node(atom) {
            Node::Stack(depth) => Some((*depth, affine.constant)),
            _ => None,
        }
    }

    fn run_region(
        &mut self,
        activation: &mut Activation<'_>,
        region: Option<u16>,
        entry: State,
    ) -> Option<RegionOut> {
        let shape = activation.shape;
        let start = match region {
            Some(ordinal) => shape.loops[usize::from(ordinal)].header,
            None => 0,
        };
        let order = shape.order(region, start);
        let mut incoming: BTreeMap<u32, Vec<(State, BTreeSet<u32>)>> =
            BTreeMap::new();
        incoming.insert(start, vec![(entry, BTreeSet::new())]);
        let mut out = RegionOut {
            latches: Vec::new(),
            exits: Vec::new(),
        };
        for node in order {
            let Some(arrivals) = incoming.remove(&node) else {
                continue;
            };
            let mut dominators = arrivals
                .iter()
                .map(|(_, set)| set.clone())
                .reduce(|left, right| {
                    left.intersection(&right).copied().collect()
                })
                .unwrap_or_default();
            dominators.insert(node);
            let state = self.merge_states(
                arrivals.into_iter().map(|(state, _)| state).collect(),
            )?;
            let routes = match shape.child_at(region, node) {
                Some(child) => self
                    .run_loop(activation, child, state)?
                    .into_iter()
                    .map(|(target, state)| (target, state, None))
                    .collect::<Vec<_>>(),
                None => self.run_block(activation, node, state)?,
            };
            for (target, state, condition) in routes {
                if region.is_some() && target == start {
                    out.latches.push((state, dominators.clone()));
                    continue;
                }
                match shape.node_of(region, target) {
                    None => out.exits.push((target, state, condition)),
                    Some(next) => incoming
                        .entry(next)
                        .or_default()
                        .push((state, dominators.clone())),
                }
            }
        }
        Some(out)
    }

    fn header_state(
        &mut self,
        ordinal: u16,
        entry: &State,
        carried: &BTreeMap<Location, Mem>,
        inductions: &BTreeMap<Location, i64>,
    ) -> State {
        let mut state = entry.clone();
        let counter = self.graph.intern(Node::Counter(ordinal));
        for (&location, &mem) in carried {
            let initial = match entry.get(location) {
                Some((_, value)) => value,
                None => self.graph.opaque(),
            };
            let value = if let Some(&step) = inductions.get(&location) {
                let step = self.graph.int(step);
                let advanced = self.graph.binary(Op::Mul, 64, counter, step);
                self.graph.binary(Op::Add, 64, initial, advanced)
            } else {
                let header = self.graph.intern(Node::Header(ordinal, location));
                self.graph.standing.insert(header, initial);
                header
            };
            state.set(location, mem, value);
        }
        state
    }

    fn run_loop(
        &mut self,
        activation: &mut Activation<'_>,
        local: u16,
        entry: State,
    ) -> Option<Vec<(u32, State)>> {
        if activation.mode == Mode::Pure {
            return None;
        }
        let ordinal = activation.global(local);
        let parent = activation.shape.loops[usize::from(local)]
            .parent
            .map(|parent| activation.global(parent))
            .or(activation.enclosing);
        let mark = self.mark();
        let returns = activation.returns.len();
        // A loop whose first iteration leaves on every path runs once, with
        // the entry values themselves.
        let first_store = self.stores.len();
        let once = self.run_region(activation, Some(local), entry.clone())?;
        if once.latches.is_empty() {
            for store in &mut self.stores[first_store..] {
                if store.nest == Some(ordinal) {
                    store.nest = parent;
                }
            }
            let counter = self.graph.intern(Node::Counter(ordinal));
            self.loops[usize::from(ordinal)] = Some(LoopFacts {
                parent,
                counter,
                inductions: Vec::new(),
                carried: Vec::new(),
                exits: Vec::new(),
            });
            let mut grouped: BTreeMap<u32, Vec<State>> = BTreeMap::new();
            for (target, state, _) in once.exits {
                grouped.entry(target).or_default().push(state);
            }
            let mut routes = Vec::new();
            for (target, states) in grouped {
                routes.push((target, self.merge_states(states)?));
            }
            return Some(routes);
        }
        self.rewind(mark);
        activation.returns.truncate(returns);
        let mut carried: BTreeMap<Location, Mem> = BTreeMap::new();
        let mut rounds = 0;
        let (header, latch) = loop {
            let header =
                self.header_state(ordinal, &entry, &carried, &BTreeMap::new());
            let out =
                self.run_region(activation, Some(local), header.clone())?;
            self.rewind(mark);
            activation.returns.truncate(returns);
            let latch = self.merge_states(
                out.latches.into_iter().map(|(state, _)| state).collect(),
            )?;
            let mut grew = false;
            for location in
                latch.locations().into_iter().chain(header.locations())
            {
                if carried.contains_key(&location) {
                    continue;
                }
                let (before, after) =
                    (header.get(location), latch.get(location));
                if before.map(|value| value.1) != after.map(|value| value.1) {
                    let mem = after
                        .or(before)
                        .map(|value| value.0)
                        .unwrap_or(Mem::WORD);
                    carried.insert(location, mem);
                    grew = true;
                }
            }
            if !grew {
                break (header, latch);
            }
            rounds += 1;
            if rounds > MAX_CARRIED_ROUNDS {
                return None;
            }
        };
        let mut inductions = BTreeMap::new();
        for (&location, &mem) in &carried {
            if mem.float
                || matches!(location, Location::Register(Bank::Float, _))
            {
                continue;
            }
            let (Some((_, before)), Some((_, after))) =
                (header.get(location), latch.get(location))
            else {
                continue;
            };
            let step =
                self.graph.affine(after).minus(self.graph.affine(before));
            if step.terms.is_empty() && step.constant != 0 {
                inductions.insert(location, step.constant);
            }
        }
        let header = self.header_state(ordinal, &entry, &carried, &inductions);
        let first_store = self.stores.len();
        let out = self.run_region(activation, Some(local), header.clone())?;
        let every = out
            .latches
            .iter()
            .map(|(_, set)| set.clone())
            .reduce(|left, right| left.intersection(&right).copied().collect())
            .unwrap_or_default();
        for store in &mut self.stores[first_store..] {
            if store.nest == Some(ordinal) {
                store.every = every.contains(&store.block);
            }
        }
        let latch = self.merge_states(
            out.latches.into_iter().map(|(state, _)| state).collect(),
        )?;
        let counter = self.graph.intern(Node::Counter(ordinal));
        let mut facts = LoopFacts {
            parent,
            counter,
            inductions: Vec::new(),
            carried: Vec::new(),
            exits: Vec::new(),
        };
        let mut grouped: BTreeMap<u32, Vec<State>> = BTreeMap::new();
        for (target, state, condition) in out.exits {
            if let Some(condition) = condition {
                facts.exits.push(condition);
            }
            grouped.entry(target).or_default().push(state);
        }
        // A carried location is live when a later iteration, an exit or a
        // store of this loop reads its header value.
        let mut readers = facts.exits.clone();
        readers.extend(
            self.stores[first_store..]
                .iter()
                .flat_map(|store| [store.address, store.value]),
        );
        readers.extend(
            carried.keys().filter_map(|&location| {
                latch.get(location).map(|value| value.1)
            }),
        );
        for &location in carried.keys() {
            let initial = match entry.get(location) {
                Some((_, value)) => value,
                None => self.graph.opaque(),
            };
            if let Some(&step) = inductions.get(&location) {
                facts.inductions.push((location, initial, step));
            } else {
                let (Some((_, head)), Some((_, after))) =
                    (header.get(location), latch.get(location))
                else {
                    continue;
                };
                let mut budget = 1 << 16;
                if !matches!(self.graph.node(head), Node::Header(..))
                    || !readers.iter().any(|&reader| {
                        self.graph.reads(reader, head, &mut budget)
                    })
                {
                    continue;
                }
                facts.carried.push(Carried {
                    location,
                    initial,
                    header: head,
                    latch: after,
                });
            }
        }
        self.loops[usize::from(ordinal)] = Some(facts);
        let mut routes = Vec::new();
        for (target, states) in grouped {
            let mut state = self.merge_states(states)?;
            for location in state.locations() {
                let Some((mem, value)) = state.get(location) else {
                    continue;
                };
                if entry.get(location).map(|entry| entry.1) == Some(value) {
                    continue;
                }
                let exit = self.graph.intern(Node::Exit(ordinal, location));
                self.graph.standing.insert(exit, value);
                state.set(location, mem, exit);
            }
            routes.push((target, state));
        }
        Some(routes)
    }

    fn run_block(
        &mut self,
        activation: &mut Activation<'_>,
        block: u32,
        mut state: State,
    ) -> Option<Vec<(u32, State, Option<Id>)>> {
        let shape = activation.shape;
        let (start, end) = (
            shape.blocks[block as usize].start,
            shape.blocks[block as usize].end,
        );
        for local in start..end - 1 {
            let step = self.program.at(shape.first + local)?;
            self.execute(activation, &mut state, local, step, block)?;
        }
        let last = end - 1;
        let step = self.program.at(shape.first + last)?;
        let count = shape.block_of.len() as u32;
        match transfer(step, shape.first, count)? {
            Transfer::Next => {
                self.execute(activation, &mut state, last, step, block)?;
                let next =
                    shape.blocks[block as usize].successors.first().copied();
                Some(
                    next.map(|next| vec![(next, state, None)])
                        .unwrap_or_default(),
                )
            }
            Transfer::Jump(target) => {
                Some(vec![(shape.block_of[target as usize], state, None)])
            }
            Transfer::Stop => {
                if step.opcode == Opcode::Ret {
                    activation.returns.push(state);
                }
                Some(Vec::new())
            }
            Transfer::Branch(target) => {
                let taken = self.condition(&state, step)?;
                let (target, fallthrough) = (
                    shape.block_of[target as usize],
                    shape.block_of[last as usize + 1],
                );
                match self.graph.constant(taken) {
                    Some(0) => return Some(vec![(fallthrough, state, None)]),
                    Some(_) => return Some(vec![(target, state, None)]),
                    None => {}
                }
                let zero = self.graph.int(0);
                let other = self.graph.binary(Op::Eq, 64, taken, zero);
                Some(vec![
                    (target, state.clone(), Some(taken)),
                    (fallthrough, state, Some(other)),
                ])
            }
        }
    }

    fn condition(&mut self, state: &State, step: &Instruction) -> Option<Id> {
        let first = state.int[register(step, 0)?];
        match step.opcode {
            Opcode::BrIf => return Some(first),
            Opcode::BrIfNot => {
                let zero = self.graph.int(0);
                return Some(self.graph.binary(Op::Eq, 64, first, zero));
            }
            _ => {}
        }
        let (op, width, swapped) = branch_comparison(step.opcode)?;
        let second = match step.opcode.operand_layout() {
            OperandLayout::TwoRegistersTarget => state.int[register(step, 1)?],
            _ => self.graph.int(immediate(step)),
        };
        let (lhs, rhs) = if swapped {
            (second, first)
        } else {
            (first, second)
        };
        Some(self.graph.binary(op, width, lhs, rhs))
    }

    fn execute(
        &mut self,
        activation: &mut Activation<'_>,
        state: &mut State,
        local: u32,
        step: &Instruction,
        block: u32,
    ) -> Option<()> {
        use Opcode as O;
        let int = |slot: usize| register(step, slot);
        match step.opcode {
            O::Nop
            | O::PushFrame
            | O::PopFrame
            | O::PushFrameSave
            | O::PopFrameRestore => {}
            O::Xmov => state.int[int(0)?] = state.int[int(1)?],
            O::Fmov => state.float[int(0)?] = state.float[int(1)?],
            O::Xzero => state.int[int(0)?] = self.graph.int(0),
            O::Xone => state.int[int(0)?] = self.graph.int(1),
            O::Xconst8 | O::Xconst16 | O::Xconst32 | O::Xconst64 => {
                state.int[int(0)?] = self.graph.int(step.immediate)
            }
            O::FConst32 => {
                state.float[int(0)?] = self.graph.intern(Node::Float(step.aux))
            }
            O::Zext8
            | O::Zext16
            | O::Zext32
            | O::Sext8
            | O::Sext16
            | O::Sext32 => {
                let (op, bytes) = match step.opcode {
                    O::Zext8 => (Op::Zext, 1),
                    O::Zext16 => (Op::Zext, 2),
                    O::Zext32 => (Op::Zext, 4),
                    O::Sext8 => (Op::Sext, 1),
                    O::Sext16 => (Op::Sext, 2),
                    _ => (Op::Sext, 4),
                };
                let value = state.int[int(1)?];
                state.int[int(0)?] = self.graph.unary(op, bytes, value);
            }
            O::Xneg32 | O::Xneg64 | O::XBnot32 | O::XBnot64 => {
                let op = if matches!(step.opcode, O::Xneg32 | O::Xneg64) {
                    Op::Neg
                } else {
                    Op::Not
                };
                let width = if matches!(step.opcode, O::Xneg32 | O::XBnot32) {
                    32
                } else {
                    64
                };
                let value = state.int[int(1)?];
                state.int[int(0)?] = self.graph.unary(op, width, value);
            }
            O::XSelect32 | O::XSelect64 => {
                let (condition, taken, other) = (
                    state.int[int(1)?],
                    state.int[int(2)?],
                    state.int[int(3)?],
                );
                state.int[int(0)?] = self.graph.select(condition, taken, other);
            }
            O::FSelect32 => {
                let (condition, taken, other) = (
                    state.int[int(1)?],
                    state.float[int(2)?],
                    state.float[int(3)?],
                );
                state.float[int(0)?] =
                    self.graph.select(condition, taken, other);
            }
            O::Fadd32
            | O::Fsub32
            | O::Fmul32
            | O::Fdiv32
            | O::Fmaximum32
            | O::Fminimum32 => {
                let op = match step.opcode {
                    O::Fadd32 => Op::FAdd,
                    O::Fsub32 => Op::FSub,
                    O::Fmul32 => Op::FMul,
                    O::Fdiv32 => Op::FDiv,
                    O::Fmaximum32 => Op::FMax,
                    _ => Op::FMin,
                };
                let (lhs, rhs) = (state.float[int(1)?], state.float[int(2)?]);
                state.float[int(0)?] = self.graph.binary(op, 32, lhs, rhs);
            }
            O::Fneg32
            | O::Fabs32
            | O::Fsqrt32
            | O::Fexp32
            | O::Flog32
            | O::Fsin32
            | O::Fcos32
            | O::Ftanh32
            | O::Ferf32
            | O::Fround32 => {
                let op = match step.opcode {
                    O::Fneg32 => Op::FNeg,
                    O::Fabs32 => Op::FAbs,
                    O::Fsqrt32 => Op::FSqrt,
                    O::Flog32 => Op::FLog,
                    O::Fsin32 => Op::FSin,
                    O::Fcos32 => Op::FCos,
                    O::Ftanh32 => Op::FTanh,
                    O::Ferf32 => Op::FErf,
                    O::Fround32 => Op::FRound,
                    _ => Op::FExp,
                };
                let value = state.float[int(1)?];
                state.float[int(0)?] = self.graph.unary(op, 32, value);
            }
            O::Fpow32 => {
                let (lhs, rhs) = (state.float[int(1)?], state.float[int(2)?]);
                state.float[int(0)?] =
                    self.graph.binary(Op::FPow, 32, lhs, rhs);
            }
            O::F32FromF16
            | O::F32FromBf16
            | O::F32FromF8E4m3
            | O::F32FromF8E5m2 => {
                let (op, width) = match step.opcode {
                    O::F32FromF16 => (Op::FromHalf, 16),
                    O::F32FromBf16 => (Op::FromBrain, 16),
                    O::F32FromF8E4m3 => (Op::FromE4m3, 8),
                    _ => (Op::FromE5m2, 8),
                };
                let value = state.int[int(1)?];
                state.float[int(0)?] = self.graph.unary(op, width, value);
            }
            O::F16FromF32
            | O::Bf16FromF32
            | O::F8E4m3FromF32
            | O::F8E5m2FromF32 => {
                let (op, width) = match step.opcode {
                    O::F16FromF32 => (Op::ToHalf, 16),
                    O::Bf16FromF32 => (Op::ToBrain, 16),
                    O::F8E4m3FromF32 => (Op::ToE4m3, 8),
                    _ => (Op::ToE5m2, 8),
                };
                let value = state.float[int(1)?];
                state.int[int(0)?] = self.graph.unary(op, width, value);
            }
            O::Feq32 | O::Fneq32 | O::Flt32 | O::Flteq32 => {
                let op = match step.opcode {
                    O::Feq32 => Op::FEq,
                    O::Fneq32 => Op::FNe,
                    O::Flt32 => Op::FLt,
                    _ => Op::FLe,
                };
                let (lhs, rhs) = (state.float[int(1)?], state.float[int(2)?]);
                state.int[int(0)?] = self.graph.binary(op, 32, lhs, rhs);
            }
            O::BitcastFloatFromInt32 | O::BitcastFloatFromInt64 => {
                let width = if step.opcode == O::BitcastFloatFromInt32 {
                    32
                } else {
                    64
                };
                let value = state.int[int(1)?];
                state.float[int(0)?] =
                    self.graph.unary(Op::FromBits, width, value);
            }
            O::BitcastIntFromFloat32 | O::BitcastIntFromFloat64 => {
                let width = if step.opcode == O::BitcastIntFromFloat32 {
                    32
                } else {
                    64
                };
                let value = state.float[int(1)?];
                state.int[int(0)?] = self.graph.unary(Op::ToBits, width, value);
            }
            O::F32FromX32S
            | O::F32FromX32U
            | O::F32FromX64S
            | O::F32FromX64U => {
                let (op, width) = match step.opcode {
                    O::F32FromX32S => (Op::FromSigned, 32),
                    O::F32FromX32U => (Op::FromUnsigned, 32),
                    O::F32FromX64S => (Op::FromSigned, 64),
                    _ => (Op::FromUnsigned, 64),
                };
                let value = state.int[int(1)?];
                state.float[int(0)?] = self.graph.unary(op, width, value);
            }
            O::Call | O::Call1 | O::Call2 | O::Call3 | O::Call4 => {
                self.call(activation, state, local, step, block)?
            }
            O::MemorySet => self.fill(activation, state, step, block)?,
            O::MemoryCopy | O::MemoryMove if self.runs.is_some() => {
                if activation.mode == Mode::Pure {
                    return None;
                }
                let run = RunFact {
                    nest: activation.nest(block),
                    destination: state.int[int(0)?],
                    source: Some(state.int[int(1)?]),
                    byte: None,
                    bytes: state.int[int(2)?],
                };
                self.runs.as_mut()?.push(run);
                state.frame.clear();
            }
            opcode => {
                if let Some((op, width, form)) = integer_operation(opcode) {
                    let lhs = state.int[int(1)?];
                    let rhs = match form {
                        Form::Registers => state.int[int(2)?],
                        Form::Immediate => self.graph.int(immediate(step)),
                    };
                    state.int[int(0)?] = self.graph.binary(op, width, lhs, rhs);
                } else {
                    self.access(activation, state, step, block)?;
                }
            }
        }
        Some(())
    }

    fn access(
        &mut self,
        activation: &mut Activation<'_>,
        state: &mut State,
        step: &Instruction,
        block: u32,
    ) -> Option<()> {
        let access = step.opcode.access()?;
        if access.atomic.is_some() || access.family == AddressFamily::Guarded {
            return None;
        }
        let mem = match access.value {
            Moved::Integer { signed } => Mem {
                bytes: access.width.bytes(),
                float: false,
                signed,
            },
            Moved::Float => Mem {
                bytes: access.width.bytes(),
                float: true,
                signed: false,
            },
            Moved::Vector { .. } => return None,
        };
        let indexed = matches!(
            step.opcode.operand_layout(),
            OperandLayout::AddressIndexedLoad
                | OperandLayout::AddressIndexedStore
        );
        let mut address = state.int[register(step, 1)?];
        if indexed {
            let index = state.int[register(step, 2)?];
            let scale = self.graph.int(1_i64 << (step.aux & 7));
            let scaled = self.graph.binary(Op::Mul, 64, index, scale);
            address = self.graph.binary(Op::Add, 64, address, scaled);
        }
        let displacement = self.graph.int(step.immediate);
        address = self.graph.binary(Op::Add, 64, address, displacement);
        let target = register(step, 0)?;
        let slot = self.frame_slot(address);
        match access.direction {
            Direction::Read => {
                let value = match slot
                    .and_then(|slot| state.frame.get(&slot).copied())
                {
                    Some((stored, value)) => {
                        match self.reinterpret(stored, value, mem) {
                            Some(value) => value,
                            None => self.graph.opaque(),
                        }
                    }
                    _ if slot.is_some() => self.graph.opaque(),
                    _ => self.graph.intern(Node::Load(mem, address)),
                };
                if mem.float {
                    state.float[target] = value;
                } else {
                    state.int[target] = value;
                }
            }
            Direction::Write => {
                let mut value = if mem.float {
                    state.float[target]
                } else {
                    state.int[target]
                };
                while !mem.float
                    && let Node::Unary(Op::Zext | Op::Sext, bytes, inner) =
                        *self.graph.node(value)
                    && bytes >= mem.bytes
                {
                    value = inner;
                }
                if let Some(slot) = slot {
                    if activation.mode == Mode::Pure
                        && slot.0 < activation.depth
                    {
                        return None;
                    }
                    state.frame.insert(slot, (mem, value));
                } else {
                    if activation.mode == Mode::Pure {
                        return None;
                    }
                    self.stores.push(StoreFact {
                        nest: activation.nest(block),
                        every: false,
                        mem,
                        address,
                        value,
                        block,
                    });
                }
            }
            Direction::ReadModifyWrite => return None,
        }
        Some(())
    }

    fn call(
        &mut self,
        activation: &mut Activation<'_>,
        state: &mut State,
        local: u32,
        step: &Instruction,
        block: u32,
    ) -> Option<()> {
        let named = match step.opcode.operand_layout() {
            OperandLayout::OneRegisterRecord => 1,
            OperandLayout::TwoRegistersRecord => 2,
            OperandLayout::ThreeRegistersRecord => 3,
            OperandLayout::FourRegistersRecord => 4,
            _ => 0,
        };
        let moved = (0..named)
            .map(|slot| register(step, slot).map(|source| state.int[source]))
            .collect::<Option<Vec<_>>>()?;
        for (slot, value) in moved.into_iter().enumerate() {
            state.int[slot] = value;
        }
        let callee = self.program.callee(Site {
            record: activation.record,
            index: local,
        })?;
        let function = self.program.function_by_record(callee)?;
        let result = match function.returns.first() {
            Some(parameter) => Some(bank(parameter.ty)?),
            None => None,
        };
        if function.returns.len() > 1 {
            return None;
        }
        let depth = activation.depth + 1;
        let mut value = None;
        let mut frame = None;
        let mut kept = false;
        if activation.depth < MAX_INLINE_DEPTH {
            match self.inline(callee, state, depth) {
                Some(inlined) => value = inlined,
                None if activation.mode != Mode::Pure
                    && activation.enclosing.is_none()
                    && activation.shape.innermost[block as usize].is_none() =>
                {
                    match self.specialize(callee, state, depth) {
                        Some((inlined, written)) => {
                            value = inlined;
                            frame = Some(written);
                        }
                        None => kept = true,
                    }
                }
                None => kept = true,
            }
        } else {
            kept = true;
        }
        if kept {
            if activation.mode == Mode::Pure {
                return None;
            }
            let ordinal = self.calls.len() as u32;
            self.calls.push(callee);
            let (mut integers, mut floats) = (Vec::new(), Vec::new());
            for parameter in &function.params {
                match bank(parameter.ty) {
                    Some(Bank::Int) => {
                        integers.extend(state.int.get(integers.len()).copied())
                    }
                    Some(Bank::Float) => {
                        floats.extend(state.float.get(floats.len()).copied())
                    }
                    None => {}
                }
            }
            self.call_facts.push(CallFact {
                callee,
                nest: activation.nest(block),
                integers,
                floats,
            });
            state.frame.clear();
            value = result
                .map(|bank| self.graph.intern(Node::Result(ordinal, bank)));
        }
        if let Some(frame) = frame {
            state.frame = frame;
        }
        for register in 0..CALLER_SAVED {
            state.int[register] = self.graph.opaque();
            state.float[register] = self.graph.opaque();
        }
        match (result, value) {
            (Some(Bank::Int), Some(value)) => state.int[0] = value,
            (Some(Bank::Float), Some(value)) => state.float[0] = value,
            _ => {}
        }
        Some(())
    }

    /// Runs a callee with loops and memory writes over the argument values of
    /// one call site and answers its result with the caller frames it leaves.
    fn specialize(
        &mut self,
        record: u32,
        caller: &State,
        depth: u8,
    ) -> Option<(Option<Id>, Frames)> {
        let function = self.program.function_by_record(record)?;
        if function.count > MAX_STEPS {
            return None;
        }
        let shape = Shape::read(self.program, function)?;
        let base = self.loops.len();
        if base + shape.loops.len() > usize::from(u16::MAX) {
            return None;
        }
        self.loops
            .extend(std::iter::repeat_n(None, shape.loops.len()));
        let mark = self.mark();
        let mut entry = caller.clone();
        entry.int[STACK_REGISTER] = self.graph.intern(Node::Stack(depth));
        let mut activation = Activation {
            record,
            shape: &shape,
            depth,
            mode: Mode::Inline,
            loop_base: base as u16,
            enclosing: None,
            returns: Vec::new(),
        };
        let returned =
            self.run_region(&mut activation, None, entry).and_then(|_| {
                self.merge_states(std::mem::take(&mut activation.returns))
            });
        let Some(returned) = returned else {
            self.rewind(mark);
            self.loops.truncate(base);
            return None;
        };
        let value = function
            .returns
            .first()
            .and_then(|parameter| bank(parameter.ty))
            .map(|bank| match bank {
                Bank::Int => returned.int[0],
                Bank::Float => returned.float[0],
            });
        let frame = returned
            .frame
            .into_iter()
            .filter(|((owner, _), _)| *owner < depth)
            .collect();
        Some((value, frame))
    }

    /// `MemorySet`: a counted byte fill. A constant fill of a frame run keeps
    /// its words; any other fill stays an effect of the record.
    fn fill(
        &mut self,
        activation: &mut Activation<'_>,
        state: &mut State,
        step: &Instruction,
        block: u32,
    ) -> Option<()> {
        let destination = state.int[register(step, 0)?];
        let byte = self.graph.constant(state.int[register(step, 1)?]);
        let count = self.graph.constant(state.int[register(step, 2)?]);
        if let (Some((owner, offset)), Some(byte), Some(count)) =
            (self.frame_slot(destination), byte, count)
            && count % 4 == 0
            && (0..=256).contains(&count)
        {
            if activation.mode == Mode::Pure && owner < activation.depth {
                return None;
            }
            state.frame.retain(|&(depth, start), _| {
                depth != owner || start + 8 <= offset || start >= offset + count
            });
            let word = self.graph.int((byte & 0xff) * 0x0101_0101);
            for index in 0..count / 4 {
                state
                    .frame
                    .insert((owner, offset + 4 * index), (Mem::WORD, word));
            }
            return Some(());
        }
        if activation.mode == Mode::Pure {
            return None;
        }
        let nest = activation.nest(block);
        match &mut self.runs {
            Some(runs) => runs.push(RunFact {
                nest,
                destination,
                source: None,
                byte: Some(state.int[register(step, 1)?]),
                bytes: state.int[register(step, 2)?],
            }),
            None => self.calls.push(u32::MAX),
        }
        state.frame.clear();
        Some(())
    }

    /// Runs a loop-free callee over the caller's registers and answers its
    /// result when the callee keeps its effects in its own frame and calls
    /// only callees of the same kind.
    fn inline(
        &mut self,
        record: u32,
        caller: &State,
        depth: u8,
    ) -> Option<Option<Id>> {
        let function = self.program.function_by_record(record)?;
        if function.count > MAX_INLINE_STEPS || function.returns.len() > 1 {
            return None;
        }
        let shape = Shape::read(self.program, function)?;
        if !shape.loops.is_empty() {
            return None;
        }
        let mut entry = caller.clone();
        entry.int[STACK_REGISTER] = self.graph.intern(Node::Stack(depth));
        let mut activation = Activation {
            record,
            shape: &shape,
            depth,
            mode: Mode::Pure,
            loop_base: 0,
            enclosing: None,
            returns: Vec::new(),
        };
        self.run_region(&mut activation, None, entry)?;
        let returned = self.merge_states(activation.returns)?;
        Some(
            function
                .returns
                .first()
                .and_then(|parameter| bank(parameter.ty))
                .map(|bank| match bank {
                    Bank::Int => returned.int[0],
                    Bank::Float => returned.float[0],
                }),
        )
    }
}

/// Reads one record into its dataflow summary when every step belongs to the
/// modelled integer, floating-point, memory and call rows.
pub(crate) fn summarize(image: &Image, record: u32) -> Option<Summary> {
    read_summary(image, record, false)
}

/// [`summarize`] that also reads counted copies and fills as [`RunFact`]s.
pub(crate) fn summarize_runs(image: &Image, record: u32) -> Option<Summary> {
    read_summary(image, record, true)
}

fn read_summary(image: &Image, record: u32, runs: bool) -> Option<Summary> {
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.count > MAX_STEPS || function.returns.len() > 1 {
        return None;
    }
    let mut integer_parameters = 0_u8;
    let mut float_parameters = 0_u8;
    for parameter in &function.params {
        match bank(parameter.ty)? {
            Bank::Int => integer_parameters += 1,
            Bank::Float => float_parameters += 1,
        }
    }
    let shape = Shape::read(program, function)?;
    let mut executor = Executor {
        program,
        graph: Graph::default(),
        loops: vec![None; shape.loops.len()],
        stores: Vec::new(),
        calls: Vec::new(),
        call_facts: Vec::new(),
        runs: runs.then(Vec::new),
    };
    let entry = State::entry(&mut executor.graph);
    let mut activation = Activation {
        record,
        shape: &shape,
        depth: 0,
        mode: Mode::Top,
        loop_base: 0,
        enclosing: None,
        returns: Vec::new(),
    };
    executor.run_region(&mut activation, None, entry)?;
    let returned = executor.merge_states(activation.returns)?;
    let result = function
        .returns
        .first()
        .and_then(|parameter| bank(parameter.ty))
        .map(|bank| match bank {
            Bank::Int => returned.int[0],
            Bank::Float => returned.float[0],
        });
    let mut graph = executor.graph;
    let loops = executor
        .loops
        .into_iter()
        .enumerate()
        .map(|(ordinal, facts)| {
            facts.unwrap_or_else(|| LoopFacts {
                parent: None,
                counter: graph.intern(Node::Counter(ordinal as u16)),
                inductions: Vec::new(),
                carried: Vec::new(),
                exits: Vec::new(),
            })
        })
        .collect();
    Some(Summary {
        integer_parameters,
        float_parameters,
        returns: function
            .returns
            .iter()
            .map(|parameter| parameter.ty)
            .collect(),
        graph,
        loops,
        stores: executor.stores,
        calls: executor.calls,
        call_facts: executor.call_facts,
        runs: executor.runs.unwrap_or_default(),
        result,
    })
}
