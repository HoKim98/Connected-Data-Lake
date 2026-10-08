//! The value graph and the structured statements of one record.
//!
//! The body is read once, region by region in reverse postorder: the record
//! body first, each natural loop as one node of the region around it. Every
//! register of every file is a location; a block's state is the value each
//! location holds as the block begins, merged from the blocks reaching it by
//! choosing on the predicate of each incoming edge. A block's own predicate
//! is its immediate dominator's where the block runs on every path through
//! that dominator, and the disjunction of its incoming edges otherwise.
//!
//! A loop carries every location some step of its blocks writes. The head of
//! an iteration reads them as [`Node::Header`] atoms; the latch hands the next
//! values back; each way out leaves the values that edge holds, and the
//! region after the loop reads them as [`Node::Exit`] atoms.

use std::collections::{BTreeMap, BTreeSet};

use polyasm_format::{
    access::{AddressFamily, Direction, Value as Moved},
    bank::Bank as FileBank,
    executable::{AtomicOperation, ByteOrder, Opcode, OperandLayout},
    immediate::Immediate,
    ir::{Program as _, Site},
    width::Width,
    written::{Field, Written},
};
use polytime_core::portable::decode::{Instruction, Program};

use crate::consts::lift::ssa::{LOCATIONS, RETURN, ROUTE};
use crate::lift::{
    ir::{
        Bank, Bin, Callee, Element, FILE, Kind, Loop, LoopExit, Mem, Node,
        REGISTERS, Region, STACK, Stmt, Un, V, Wide, register_at, slot,
    },
    loops::{Edge, End, Shape, Unshaped},
};

/// Why a record has no lifted form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unlifted {
    Shape(Unshaped),
    /// A row the lift gives no meaning, at a program index.
    Opcode {
        opcode: Opcode,
        at: u32,
    },
    /// A row names a register slot its schema leaves empty.
    Operand {
        at: u32,
    },
    /// A loop writes a location its carried set left out.
    Carried {
        at: u32,
    },
}

type State = Vec<V>;

/// What leaving one node of a region does: where it goes, with which state,
/// under which predicate. The target `RETURN` is the record's own return.
type Route = (u32, State, V);

/// Whether every call answers `location` as it found it: the stack pointer,
/// which every body releases to its entry value, and each register of the
/// integer bank a frame save names (`polyasm_format::saved`), which every
/// body either leaves alone or saves and restores for its caller.
fn preserved(location: usize) -> bool {
    let (bank, register) = register_at(location);
    bank == Bank::Int
        && (register == STACK
            || polyasm_format::register::Register::named(register).is_some_and(
                |named| polyasm_format::saved::naming(named).is_some(),
            ))
}

struct Builder<'a> {
    program: &'a Program,
    shape: &'a Shape,
    record: u32,
    nodes: Vec<Node>,
    index: BTreeMap<Node, V>,
    /// The scope each node is computed in: 0 for the body, `1 + loop`.
    scope: Vec<u32>,
    /// Nesting depth of each scope.
    depth: Vec<u32>,
    /// The scope around each loop's statement.
    around: Vec<u32>,
    /// Open scopes, innermost last, with their statements so far.
    open: Vec<(u32, Vec<Stmt>)>,
    statements: u32,
    loops: u32,
    /// Registers each lifted callee returns as it found them.
    transparent: &'a BTreeMap<u32, Vec<bool>>,
    at: u32,
    zero: V,
    one: V,
    returns: Vec<(State, V)>,
    /// The value each frame save wrote, by the address of its slot: a
    /// restore from that slot answers the value saved.
    saved: BTreeMap<V, V>,
}

impl Builder<'_> {
    fn intern(&mut self, node: Node) -> V {
        if let Some(&value) = self.index.get(&node) {
            return value;
        }
        let operands = operands(&node);
        let scope = match node {
            Node::Const(_) | Node::Entry(..) | Node::Undefined => 0,
            Node::Header(looped, _) => looped + 1,
            Node::Exit(looped, _) => self.around[looped as usize],
            Node::Result(..) => self.open.last().map_or(0, |(scope, _)| *scope),
            _ => operands
                .iter()
                .map(|&operand| self.scope[operand as usize])
                .max_by_key(|&scope| self.depth[scope as usize])
                .unwrap_or(0),
        };
        let value = self.nodes.len() as V;
        self.nodes.push(node);
        self.scope.push(scope);
        self.index.insert(node, value);
        if !operands.is_empty() {
            let statement = Stmt {
                when: self.one,
                at: self.at,
                kind: Kind::Def(value),
            };
            match self.open.iter_mut().rev().find(|(open, _)| *open == scope) {
                Some((_, statements)) => statements.push(statement),
                None => self.open[0].1.push(statement),
            }
        }
        value
    }

    fn constant(&self, value: V) -> Option<u128> {
        match self.nodes[value as usize] {
            Node::Const(constant) => Some(constant),
            _ => None,
        }
    }

    fn int(&mut self, value: u64) -> V {
        self.intern(Node::Const(u128::from(value)))
    }

    fn un(&mut self, op: Un, operand: V) -> V {
        if let Some(constant) = self.constant(operand)
            && let Some(folded) = crate::lift::eval::unary(op, constant)
        {
            return self.intern(Node::Const(folded));
        }
        self.intern(Node::Un(op, operand))
    }

    fn bin(&mut self, op: Bin, left: V, right: V) -> V {
        if let (Some(a), Some(b)) = (self.constant(left), self.constant(right))
            && let Some(folded) = crate::lift::eval::binary(op, a, b)
        {
            return self.intern(Node::Const(folded));
        }
        if op == Bin::Sub64
            && let Some(constant) = self.constant(right)
        {
            let negated = self.intern(Node::Const(u128::from(
                (constant as u64).wrapping_neg(),
            )));
            return self.bin(Bin::Add64, left, negated);
        }
        let (left, right) = if commutative(op)
            && (self.constant(left).is_some() && self.constant(right).is_none()
                || self.constant(left).is_some()
                    == self.constant(right).is_some()
                    && left > right)
        {
            (right, left)
        } else {
            (left, right)
        };
        if op == Bin::Add64
            && let Some(constant) = self.constant(right)
            && let Node::Bin(Bin::Add64, inner, offset) =
                self.nodes[left as usize]
            && let Some(previous) = self.constant(offset)
        {
            let total = self.intern(Node::Const(u128::from(
                (previous as u64).wrapping_add(constant as u64),
            )));
            return self.bin(Bin::Add64, inner, total);
        }
        match (op, self.constant(right)) {
            (
                Bin::Add64
                | Bin::Or64
                | Bin::Xor64
                | Bin::Sub64
                | Bin::Shl64
                | Bin::ShrU64,
                Some(0),
            ) => return left,
            (Bin::Mul64, Some(1)) => return left,
            _ => {}
        }
        self.intern(Node::Bin(op, left, right))
    }

    fn and(&mut self, left: V, right: V) -> V {
        if left == self.one || left == right {
            return right;
        }
        if right == self.one {
            return left;
        }
        if left == self.zero || right == self.zero {
            return self.zero;
        }
        self.bin(Bin::And64, left, right)
    }

    fn or(&mut self, left: V, right: V) -> V {
        if left == self.zero || left == right {
            return right;
        }
        if right == self.zero {
            return left;
        }
        if left == self.one || right == self.one {
            return self.one;
        }
        self.bin(Bin::Or64, left, right)
    }

    /// `condition` with the conjunct `factor` taken out of its conjunction.
    fn strip(&mut self, condition: V, factor: V) -> V {
        if condition == factor {
            return self.one;
        }
        match self.nodes[condition as usize] {
            Node::Bin(Bin::And64, left, right) => {
                let (left, right) =
                    (self.strip(left, factor), self.strip(right, factor));
                self.and(left, right)
            }
            _ => condition,
        }
    }

    fn not(&mut self, value: V) -> V {
        if value == self.one {
            return self.zero;
        }
        if value == self.zero {
            return self.one;
        }
        let zero = self.zero;
        self.bin(Bin::Eq64, value, zero)
    }

    fn select(&mut self, condition: V, taken: V, other: V) -> V {
        if taken == other || condition == self.one {
            return taken;
        }
        if condition == self.zero {
            return other;
        }
        self.intern(Node::Select {
            condition,
            condition_bits: 64,
            taken,
            other,
            bits: 128,
        })
    }

    /// The statement ordinal the next statement takes, and its result atoms.
    fn results(&mut self, count: u8) -> (u32, Vec<V>) {
        let ordinal = self.statements;
        self.statements += 1;
        let results = (0..count)
            .map(|index| self.intern(Node::Result(ordinal, index)))
            .collect();
        (ordinal, results)
    }

    fn emit(&mut self, when: V, kind: Kind) {
        let at = self.at;
        if let Some((_, statements)) = self.open.last_mut() {
            statements.push(Stmt { when, at, kind });
        }
    }

    fn merge(&mut self, arrivals: Vec<(State, V)>) -> State {
        if arrivals.len() == 1 {
            return arrivals
                .into_iter()
                .next()
                .map(|(state, _)| state)
                .unwrap_or_default();
        }
        let mut merged = arrivals[0].0.clone();
        for location in 0..LOCATIONS {
            let first = arrivals[0].0[location];
            if arrivals.iter().all(|(state, _)| state[location] == first) {
                continue;
            }
            let mut value = arrivals[arrivals.len() - 1].0[location];
            for (state, condition) in
                arrivals[..arrivals.len() - 1].iter().rev()
            {
                value = self.select(*condition, state[location], value);
            }
            merged[location] = value;
        }
        merged
    }
}

fn operands(node: &Node) -> Vec<V> {
    match *node {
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

const fn commutative(op: Bin) -> bool {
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
            | Bin::Eq32
            | Bin::Eq64
            | Bin::Ne32
            | Bin::Ne64
    )
}

fn file_bank(bank: FileBank) -> Bank {
    match bank {
        FileBank::Integer => Bank::Int,
        FileBank::Float => Bank::Float,
        FileBank::Vector => Bank::Vector,
    }
}

/// The location one operand slot of one step names.
fn location(
    step: &Instruction,
    operand: usize,
    at: u32,
) -> Result<usize, Unlifted> {
    let register = step
        .regs
        .get(operand)
        .copied()
        .flatten()
        .ok_or(Unlifted::Operand { at })?;
    let bank = step
        .opcode
        .banks()
        .slots()
        .get(operand)
        .copied()
        .flatten()
        .ok_or(Unlifted::Operand { at })?;
    let number = register.number();
    if usize::from(number) >= REGISTERS {
        return Err(Unlifted::Operand { at });
    }
    Ok(slot(file_bank(bank), number))
}

/// The locations one step writes.
fn writes(step: &Instruction) -> Vec<usize> {
    let named = |operand: usize| location(step, operand, 0).ok();
    match polyasm_format::written::written(step.opcode) {
        Written::Nothing | Written::Memory | Written::Spill => Vec::new(),
        Written::One(field) => {
            let operand = match field {
                Field::Answer
                | Field::Into
                | Field::Lhs
                | Field::Value
                | Field::IntoLow => 0,
                Field::IntoHigh => 1,
            };
            named(operand).into_iter().collect()
        }
        Written::Halves { .. } => {
            [named(0), named(1)].into_iter().flatten().collect()
        }
        Written::Unnamed => {
            // Frame rows move the stack pointer and restore their bank.
            let mut written = vec![slot(Bank::Int, STACK)];
            if step.opcode.operand_layout() == OperandLayout::TwoU16 {
                for bit in 0..u32::BITS {
                    if step.aux >> bit & 1 == 1
                        && let Some(register) =
                            polyasm_format::saved::named(bit)
                    {
                        written.push(slot(Bank::Int, register.number()));
                    }
                }
            }
            if step.opcode == Opcode::XmovFp
                && let Some(into) = named(0)
            {
                written.push(into);
            }
            written
        }
        Written::Called => (0..FILE).collect(),
    }
}

/// The constant of a two-register step whose second operand is a number.
fn constant_operand(step: &Instruction) -> i64 {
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

fn binary_row(opcode: Opcode) -> Option<Bin> {
    use Opcode as O;
    Some(match opcode {
        O::Xadd32 | O::Xadd32U8 | O::Xadd32U32 => Bin::Add32,
        O::Xadd64 | O::Xadd64U8 | O::Xadd64U32 => Bin::Add64,
        O::Xsub32 | O::Xsub32U8 | O::Xsub32U32 => Bin::Sub32,
        O::Xsub64 | O::Xsub64U8 | O::Xsub64U32 => Bin::Sub64,
        O::XMul32 | O::Xmul32S8 | O::Xmul32S32 => Bin::Mul32,
        O::XMul64 | O::Xmul64S8 | O::Xmul64S32 => Bin::Mul64,
        O::XBand32 | O::Xband32S8 | O::Xband32S32 => Bin::And32,
        O::XBand64 | O::Xband64S8 | O::Xband64S32 => Bin::And64,
        O::XBor32 | O::Xbor32S8 | O::Xbor32S32 => Bin::Or32,
        O::XBor64 | O::Xbor64S8 | O::Xbor64S32 => Bin::Or64,
        O::XBxor32 | O::Xbxor32S8 | O::Xbxor32S32 => Bin::Xor32,
        O::XBxor64 | O::Xbxor64S8 | O::Xbxor64S32 => Bin::Xor64,
        O::Xshl32 | O::Xshl32U6 => Bin::Shl32,
        O::Xshl64 | O::Xshl64U6 => Bin::Shl64,
        O::Xshr32U | O::Xshr32UU6 => Bin::ShrU32,
        O::Xshr64U | O::Xshr64UU6 => Bin::ShrU64,
        O::Xshr32S | O::Xshr32SU6 => Bin::ShrS32,
        O::Xshr64S | O::Xshr64SU6 => Bin::ShrS64,
        O::Xrotl32 => Bin::Rotl32,
        O::Xrotl64 => Bin::Rotl64,
        O::Xrotr32 => Bin::Rotr32,
        O::Xrotr64 => Bin::Rotr64,
        O::XDiv32U => Bin::DivU32,
        O::XDiv64U => Bin::DivU64,
        O::XDiv32S => Bin::DivS32,
        O::XDiv64S => Bin::DivS64,
        O::XRem32U => Bin::RemU32,
        O::XRem64U => Bin::RemU64,
        O::XRem32S => Bin::RemS32,
        O::XRem64S => Bin::RemS64,
        O::Xmin32U => Bin::MinU32,
        O::Xmin64U => Bin::MinU64,
        O::Xmax32U => Bin::MaxU32,
        O::Xmax64U => Bin::MaxU64,
        O::Xmin32S => Bin::MinS32,
        O::Xmin64S => Bin::MinS64,
        O::Xmax32S => Bin::MaxS32,
        O::Xmax64S => Bin::MaxS64,
        O::Xeq32 => Bin::Eq32,
        O::Xeq64 => Bin::Eq64,
        O::Xneq32 => Bin::Ne32,
        O::Xneq64 => Bin::Ne64,
        O::Xult32 => Bin::Ult32,
        O::Xult64 => Bin::Ult64,
        O::Xulteq32 => Bin::Ule32,
        O::Xulteq64 => Bin::Ule64,
        O::Xslt32 => Bin::Slt32,
        O::Xslt64 => Bin::Slt64,
        O::Xslteq32 => Bin::Sle32,
        O::Xslteq64 => Bin::Sle64,
        O::Xugt32 => Bin::Ugt32,
        O::Xugt64 => Bin::Ugt64,
        O::Xugteq32 => Bin::Uge32,
        O::Xugteq64 => Bin::Uge64,
        O::Xsgt32 => Bin::Sgt32,
        O::Xsgt64 => Bin::Sgt64,
        O::Xsgteq32 => Bin::Sge32,
        O::Xsgteq64 => Bin::Sge64,
        O::XMulHi64S => Bin::MulHiS64,
        O::XMulHi64U => Bin::MulHiU64,
        O::Fadd32 => Bin::FAdd32,
        O::Fadd64 => Bin::FAdd64,
        O::Fsub32 => Bin::FSub32,
        O::Fsub64 => Bin::FSub64,
        O::Fmul32 => Bin::FMul32,
        O::Fmul64 => Bin::FMul64,
        O::Fdiv32 => Bin::FDiv32,
        O::Fdiv64 => Bin::FDiv64,
        O::FCopySign32 => Bin::FCopySign32,
        O::FCopySign64 => Bin::FCopySign64,
        O::Feq32 => Bin::FEq32,
        O::Feq64 => Bin::FEq64,
        O::Fneq32 => Bin::FNe32,
        O::Fneq64 => Bin::FNe64,
        O::Flt32 => Bin::FLt32,
        O::Flt64 => Bin::FLt64,
        O::Flteq32 => Bin::FLe32,
        O::Flteq64 => Bin::FLe64,
        O::Fmaximum32 => Bin::FMax32,
        O::Fmaximum64 => Bin::FMax64,
        O::Fminimum32 => Bin::FMin32,
        O::Fminimum64 => Bin::FMin64,
        O::VectorAndX128 => Bin::VAnd,
        O::VectorOrX128 => Bin::VOr,
        O::VectorXorX128 => Bin::VXor,
        O::VectorCompareEq8X128 => Bin::VEq8,
        O::VectorCompareSlt8X128 => Bin::VLtS8,
        O::VectorCompareSlteq8X128 => Bin::VLeS8,
        O::VectorCompareUlt8X128 => Bin::VLtU8,
        O::VectorCompareUlteq8X128 => Bin::VLeU8,
        O::VectorShiftLeft8X128 => Bin::VShl8,
        O::VectorShiftRightUnsigned8X128 => Bin::VShrU8,
        O::VectorShiftRightSigned8X128 => Bin::VShrS8,
        O::VectorSwizzle8X128 => Bin::VSwizzle8,
        _ => return None,
    })
}

fn unary_row(opcode: Opcode) -> Option<Un> {
    use Opcode as O;
    Some(match opcode {
        O::Zext8 => Un::Zext8,
        O::Zext16 => Un::Zext16,
        O::Zext32 => Un::Zext32,
        O::Sext8 => Un::Sext8,
        O::Sext16 => Un::Sext16,
        O::Sext32 => Un::Sext32,
        O::XBnot32 => Un::Not32,
        O::XBnot64 => Un::Not64,
        O::Xneg32 => Un::Neg32,
        O::Xneg64 => Un::Neg64,
        O::XAbs32 => Un::Abs32,
        O::XAbs64 => Un::Abs64,
        O::Xclz32 => Un::Clz32,
        O::Xclz64 => Un::Clz64,
        O::Xctz32 => Un::Ctz32,
        O::Xctz64 => Un::Ctz64,
        O::Xpopcnt32 => Un::Popcnt32,
        O::Xpopcnt64 => Un::Popcnt64,
        O::Bswap16 => Un::Bswap16,
        O::Bswap32 => Un::Bswap32,
        O::Bswap64 => Un::Bswap64,
        O::Fneg32 => Un::FNeg32,
        O::Fneg64 => Un::FNeg64,
        O::Fabs32 => Un::FAbs32,
        O::Fabs64 => Un::FAbs64,
        O::Fsqrt32 => Un::FSqrt32,
        O::Fsqrt64 => Un::FSqrt64,
        O::Fexp32 => Un::FExp32,
        O::Ftrunc32 => Un::FTrunc32,
        O::Ftrunc64 => Un::FTrunc64,
        O::Ffloor32 => Un::FFloor32,
        O::Ffloor64 => Un::FFloor64,
        O::Fceil32 => Un::FCeil32,
        O::Fceil64 => Un::FCeil64,
        O::Fnearest32 => Un::FNearest32,
        O::Fnearest64 => Un::FNearest64,
        O::F32FromF64 => Un::F32FromF64,
        O::F64FromF32 => Un::F64FromF32,
        O::BitcastIntFromFloat32 | O::BitcastFloatFromInt32 => Un::Zext32,
        O::VectorSplat8X128 => Un::VSplat8,
        O::VectorBitmask8X128 => Un::VBitmask8,
        _ => return None,
    })
}

/// Float to integer conversions: (wide source, wide destination, signed,
/// saturating).
fn narrowing(opcode: Opcode) -> Option<(bool, bool, bool, bool)> {
    use Opcode as O;
    Some(match opcode {
        O::X32FromF32S => (false, false, true, false),
        O::X32FromF32U => (false, false, false, false),
        O::X32FromF64S => (true, false, true, false),
        O::X32FromF64U => (true, false, false, false),
        O::X64FromF32S => (false, true, true, false),
        O::X64FromF32U => (false, true, false, false),
        O::X64FromF64S => (true, true, true, false),
        O::X64FromF64U => (true, true, false, false),
        O::X32FromF32SSat => (false, false, true, true),
        O::X32FromF32USat => (false, false, false, true),
        O::X32FromF64SSat => (true, false, true, true),
        O::X32FromF64USat => (true, false, false, true),
        O::X64FromF32SSat => (false, true, true, true),
        O::X64FromF32USat => (false, true, false, true),
        O::X64FromF64SSat => (true, true, true, true),
        O::X64FromF64USat => (true, true, false, true),
        _ => return None,
    })
}

/// The comparison a conditional branch makes, as a 0/1 value.
fn compared(opcode: Opcode) -> Option<Bin> {
    use Opcode as O;
    let wide = polyasm_format::width::width(opcode)
        .map(|width| width == Width::Whole)?;
    let pick = |narrow: Bin, whole: Bin| if wide { whole } else { narrow };
    Some(match opcode {
        O::BrIfXeq32
        | O::BrIfXeq64
        | O::BrIfXeq32I8
        | O::BrIfXeq32I32
        | O::BrIfXeq64I8
        | O::BrIfXeq64I32 => pick(Bin::Eq32, Bin::Eq64),
        O::BrIfXneq32
        | O::BrIfXneq64
        | O::BrIfXneq32I8
        | O::BrIfXneq32I32
        | O::BrIfXneq64I8
        | O::BrIfXneq64I32 => pick(Bin::Ne32, Bin::Ne64),
        O::BrIfXslt32
        | O::BrIfXslt64
        | O::BrIfXslt32I8
        | O::BrIfXslt32I32
        | O::BrIfXslt64I8
        | O::BrIfXslt64I32 => pick(Bin::Slt32, Bin::Slt64),
        O::BrIfXslteq32
        | O::BrIfXslteq64
        | O::BrIfXslteq32I8
        | O::BrIfXslteq32I32
        | O::BrIfXslteq64I8
        | O::BrIfXslteq64I32 => pick(Bin::Sle32, Bin::Sle64),
        O::BrIfXsgt32
        | O::BrIfXsgt64
        | O::BrIfXsgt32I8
        | O::BrIfXsgt32I32
        | O::BrIfXsgt64I8
        | O::BrIfXsgt64I32 => pick(Bin::Sgt32, Bin::Sgt64),
        O::BrIfXsgteq32
        | O::BrIfXsgteq64
        | O::BrIfXsgteq32I8
        | O::BrIfXsgteq32I32
        | O::BrIfXsgteq64I8
        | O::BrIfXsgteq64I32 => pick(Bin::Sge32, Bin::Sge64),
        O::BrIfXult32
        | O::BrIfXult64
        | O::BrIfXult32U8
        | O::BrIfXult32U32
        | O::BrIfXult64U8
        | O::BrIfXult64U32 => pick(Bin::Ult32, Bin::Ult64),
        O::BrIfXulteq32
        | O::BrIfXulteq64
        | O::BrIfXulteq32U8
        | O::BrIfXulteq32U32
        | O::BrIfXulteq64U8
        | O::BrIfXulteq64U32 => pick(Bin::Ule32, Bin::Ule64),
        O::BrIfXugt32
        | O::BrIfXugt64
        | O::BrIfXugt32U8
        | O::BrIfXugt32U32
        | O::BrIfXugt64U8
        | O::BrIfXugt64U32 => pick(Bin::Ugt32, Bin::Ugt64),
        O::BrIfXugteq32
        | O::BrIfXugteq64
        | O::BrIfXugteq32U8
        | O::BrIfXugteq32U32
        | O::BrIfXugteq64U8
        | O::BrIfXugteq64U32 => pick(Bin::Uge32, Bin::Uge64),
        _ => return None,
    })
}

/// Whether a row ends its block by choosing where control goes.
fn transfers(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Jump
            | Opcode::BrTable32
            | Opcode::BrIf
            | Opcode::BrIfNot
            | Opcode::Ret
            | Opcode::Trap
    ) || compared(opcode).is_some()
}

const fn divides(op: Bin) -> Option<Bin> {
    Some(match op {
        Bin::DivU32 | Bin::DivS32 | Bin::RemU32 | Bin::RemS32 => Bin::Eq32,
        Bin::DivU64 | Bin::DivS64 | Bin::RemU64 | Bin::RemS64 => Bin::Eq64,
        _ => return None,
    })
}

impl Builder<'_> {
    fn read(
        &self,
        state: &State,
        step: &Instruction,
        operand: usize,
    ) -> Result<V, Unlifted> {
        Ok(state[location(step, operand, self.at)?])
    }

    fn write(
        &self,
        state: &mut State,
        step: &Instruction,
        operand: usize,
        value: V,
    ) -> Result<(), Unlifted> {
        state[location(step, operand, self.at)?] = value;
        Ok(())
    }

    /// The effective address of one access row.
    fn address(
        &mut self,
        state: &State,
        step: &Instruction,
        address_bytes: u8,
        family: AddressFamily,
        when: V,
    ) -> Result<V, Unlifted> {
        let mut base = self.read(state, step, 1)?;
        if address_bytes == 4 {
            base = self.un(Un::Zext32, base);
        }
        if family == AddressFamily::Zero {
            let zero = self.zero;
            let null = self.bin(Bin::Eq64, base, zero);
            let faulted = self.and(when, null);
            if faulted != self.zero {
                self.emit(faulted, Kind::Trap);
            }
        }
        let mut address = base;
        if family == AddressFamily::Indexed {
            let mut index = self.read(state, step, 2)?;
            if address_bytes == 4 {
                index = self.un(Un::Zext32, index);
            }
            let scale = self.int(1_u64.checked_shl(step.aux).unwrap_or(0));
            let scaled = self.bin(Bin::Mul64, index, scale);
            address = self.bin(Bin::Add64, address, scaled);
        }
        let displacement = self.int(step.immediate as u64);
        Ok(self.bin(Bin::Add64, address, displacement))
    }

    fn execute(
        &mut self,
        state: &mut State,
        step: &Instruction,
        local: u32,
        when: V,
    ) -> Result<(), Unlifted> {
        use Opcode as O;
        let at = self.at;
        let opcode = step.opcode;
        let unlifted = || Unlifted::Opcode { opcode, at };
        // Memory rows, the atomics among them.
        if let Some(access) = opcode.access() {
            if access.order == Some(ByteOrder::Big) {
                return Err(unlifted());
            }
            let element = match access.value {
                Moved::Integer { signed: true } => Element::Signed,
                Moved::Integer { signed: false } => Element::Unsigned,
                Moved::Float => Element::Float,
                Moved::Vector { .. } => Element::Vector,
            };
            let bytes = access.width.bytes();
            if let Some(atomic) = access.atomic {
                let address = self.address(
                    state,
                    step,
                    access.address_bytes,
                    AddressFamily::Offset,
                    when,
                )?;
                let mem = Mem {
                    bytes,
                    element: Element::Unsigned,
                };
                match atomic {
                    AtomicOperation::Load => {
                        let (_, results) = self.results(1);
                        self.emit(
                            when,
                            Kind::Load {
                                mem,
                                address,
                                result: results[0],
                            },
                        );
                        self.write(state, step, 0, results[0])?;
                    }
                    AtomicOperation::Store => {
                        let value = self.read(state, step, 2)?;
                        self.emit(
                            when,
                            Kind::Store {
                                mem,
                                address,
                                value,
                            },
                        );
                    }
                    op => {
                        let expected = self.read(state, step, 0)?;
                        let source = self.read(state, step, 2)?;
                        let (_, results) = self.results(1);
                        self.emit(
                            when,
                            Kind::Atomic {
                                op,
                                mem,
                                address,
                                expected,
                                source,
                                result: results[0],
                            },
                        );
                        self.write(state, step, 0, results[0])?;
                    }
                }
                return Ok(());
            }
            if access.family == AddressFamily::Guarded {
                return Err(unlifted());
            }
            let address = self.address(
                state,
                step,
                access.address_bytes,
                access.family,
                when,
            )?;
            let mem = Mem { bytes, element };
            match access.direction {
                Direction::Read => {
                    let (_, results) = self.results(1);
                    self.emit(
                        when,
                        Kind::Load {
                            mem,
                            address,
                            result: results[0],
                        },
                    );
                    self.write(state, step, 0, results[0])?;
                }
                Direction::Write => {
                    let value = self.read(state, step, 0)?;
                    self.emit(
                        when,
                        Kind::Store {
                            mem,
                            address,
                            value,
                        },
                    );
                }
                Direction::ReadModifyWrite => return Err(unlifted()),
            }
            return Ok(());
        }
        if let Some(op) = binary_row(opcode) {
            let left = self.read(state, step, 1)?;
            let right = match opcode.operand_layout() {
                OperandLayout::TwoRegistersU8
                | OperandLayout::TwoRegistersU32
                | OperandLayout::TwoRegistersI8 => {
                    self.int(constant_operand(step) as u64)
                }
                OperandLayout::PackedU6 => self.int(u64::from(step.aux)),
                _ => self.read(state, step, 2)?,
            };
            if let Some(checked) = divides(op) {
                let zero = self.zero;
                let divisor_zero = self.bin(checked, right, zero);
                let trapped = self.and(when, divisor_zero);
                if trapped != self.zero {
                    self.emit(trapped, Kind::Trap);
                }
            }
            let value = self.bin(op, left, right);
            return self.write(state, step, 0, value);
        }
        if let Some(op) = unary_row(opcode) {
            let operand = self.read(state, step, 1)?;
            let value = self.un(op, operand);
            return self.write(state, step, 0, value);
        }
        if let Some((wide_source, wide_destination, signed, saturating)) =
            narrowing(opcode)
        {
            let operand = self.read(state, step, 1)?;
            if !saturating {
                let traps = self.un(
                    Un::Traps {
                        wide_source,
                        wide_destination,
                        signed,
                    },
                    operand,
                );
                let trapped = self.and(when, traps);
                if trapped != self.zero {
                    self.emit(trapped, Kind::Trap);
                }
            }
            let value = self.un(
                Un::ToInt {
                    wide_source,
                    wide_destination,
                    signed,
                },
                operand,
            );
            return self.write(state, step, 0, value);
        }
        if let Some(polyasm_format::convert::Conversion::ToFloat {
            source,
            signed,
            destination,
        }) = polyasm_format::convert::converted(opcode)
        {
            let operand = self.read(state, step, 1)?;
            let value = self.un(
                Un::ToFloat {
                    source_bits: source.bits() as u8,
                    signed,
                    wide_destination: destination == Width::Whole,
                },
                operand,
            );
            return self.write(state, step, 0, value);
        }
        // A shuffle of two vectors by a constant byte order: the left read at
        // the indices below 16, the right at those from 16 to 31, every
        // other lane zero.
        if opcode == O::VectorShuffle8X128 {
            let left = self.read(state, step, 1)?;
            let right = self.read(state, step, 2)?;
            let order = step.mask.to_le_bytes();
            let pick = |from: u8| {
                u128::from_le_bytes(order.map(|at| {
                    if (from..from + 16).contains(&at) {
                        at - from
                    } else {
                        0x80
                    }
                }))
            };
            let (low, high) = (
                self.intern(Node::Const(pick(0))),
                self.intern(Node::Const(pick(16))),
            );
            let first = self.bin(Bin::VSwizzle8, left, low);
            let second = self.bin(Bin::VSwizzle8, right, high);
            let value = self.bin(Bin::VOr, first, second);
            return self.write(state, step, 0, value);
        }
        // A lane of a vector: the lane its immediate names, of the width the
        // opcode's packed declaration states.
        if let Some(lane) = opcode.packed() {
            match opcode.operand_layout() {
                OperandLayout::ThreeRegistersU8 => {
                    let index = u8::try_from(step.aux)
                        .ok()
                        .filter(|&index| index < lane.lanes)
                        .ok_or_else(unlifted)?;
                    let vector = self.read(state, step, 1)?;
                    let scalar = self.read(state, step, 2)?;
                    let value = self.bin(
                        Bin::VInsert {
                            bytes: lane.bytes,
                            lane: index,
                        },
                        vector,
                        scalar,
                    );
                    return self.write(state, step, 0, value);
                }
                OperandLayout::TwoRegistersU8 => {
                    let index = u8::try_from(step.immediate)
                        .ok()
                        .filter(|&index| index < lane.lanes)
                        .ok_or_else(unlifted)?;
                    let vector = self.read(state, step, 1)?;
                    let value = self.un(
                        Un::VExtract {
                            bytes: lane.bytes,
                            lane: index,
                            signed: lane.signed.unwrap_or(false),
                        },
                        vector,
                    );
                    return self.write(state, step, 0, value);
                }
                _ => {}
            }
        }
        if let Some(arity) = polytime_core::elementary::arity(opcode) {
            let left = self.read(state, step, 1)?;
            let value = match arity {
                polytime_core::elementary::Arity::Unary => {
                    self.un(Un::Elementary(opcode), left)
                }
                polytime_core::elementary::Arity::Binary => {
                    let right = self.read(state, step, 2)?;
                    self.bin(Bin::Elementary(opcode), left, right)
                }
            };
            return self.write(state, step, 0, value);
        }
        match opcode {
            O::Nop | O::AtomicFence => {}
            O::Xmov
            | O::Fmov
            | O::Vmov
            | O::BitcastIntFromFloat64
            | O::BitcastFloatFromInt64 => {
                let value = self.read(state, step, 1)?;
                self.write(state, step, 0, value)?;
            }
            O::Xzero => {
                let value = self.zero;
                self.write(state, step, 0, value)?;
            }
            O::Xone => {
                let value = self.one;
                self.write(state, step, 0, value)?;
            }
            O::Xconst8
            | O::Xconst16
            | O::Xconst32
            | O::Xconst64
            | O::FConst64 => {
                let value = self.int(step.immediate as u64);
                self.write(state, step, 0, value)?;
            }
            O::FConst32 => {
                let value = self.int(u64::from(step.aux));
                self.write(state, step, 0, value)?;
            }
            O::Vconst128 => {
                let value = self.intern(Node::Const(step.mask));
                self.write(state, step, 0, value)?;
            }
            O::DataAddress | O::Xpcadd | O::FunctionAddress => {
                // A row the linker resolved carries its placed address in
                // `address_target_index`.
                let address = if step.address_linked && opcode != O::Xpcadd {
                    step.address_target_index
                } else {
                    step.address
                };
                let value = self.int(u64::from(address));
                self.write(state, step, 0, value)?;
            }
            O::XmovFp => {
                let value = state[slot(Bank::Int, STACK)];
                self.write(state, step, 0, value)?;
            }
            O::XSelect32 | O::XSelect64 | O::FSelect32 | O::FSelect64 => {
                let condition_bits = polyasm_format::width::condition(opcode)
                    .map_or(64, Width::bits)
                    as u8;
                let bits = match opcode {
                    O::XSelect32 | O::FSelect32 => 32,
                    _ => 64,
                };
                let condition = self.read(state, step, 1)?;
                let taken = self.read(state, step, 2)?;
                let other = self.read(state, step, 3)?;
                let value = if let Some(constant) = self.constant(condition) {
                    let truth = constant
                        & (u128::MAX >> (128 - u32::from(condition_bits)))
                        != 0;
                    let picked = if truth { taken } else { other };
                    let cut = if bits == 32 { Un::Zext32 } else { Un::VLow };
                    self.un(cut, picked)
                } else {
                    self.intern(Node::Select {
                        condition,
                        condition_bits,
                        taken,
                        other,
                        bits,
                    })
                };
                self.write(state, step, 0, value)?;
            }
            O::Xmadd32 | O::Xmadd64 => {
                let left = self.read(state, step, 1)?;
                let right = self.read(state, step, 2)?;
                let addend = self.read(state, step, 3)?;
                let bits = if opcode == O::Xmadd32 { 32 } else { 64 };
                let value = self.intern(Node::Madd {
                    bits,
                    left,
                    right,
                    addend,
                });
                self.write(state, step, 0, value)?;
            }
            O::Xwidemul64S | O::Xwidemul64U => {
                let left = self.read(state, step, 2)?;
                let right = self.read(state, step, 3)?;
                let low = self.bin(Bin::Mul64, left, right);
                let op = if opcode == O::Xwidemul64S {
                    Bin::MulHiS64
                } else {
                    Bin::MulHiU64
                };
                let high = self.bin(op, left, right);
                self.write(state, step, 0, low)?;
                self.write(state, step, 1, high)?;
            }
            O::Xadd128 | O::Xsub128 => {
                let operands = [
                    self.read(state, step, 2)?,
                    self.read(state, step, 3)?,
                    self.read(state, step, 4)?,
                    self.read(state, step, 5)?,
                ];
                let (low, high) = if opcode == O::Xadd128 {
                    (Wide::Add128Low, Wide::Add128High)
                } else {
                    (Wide::Sub128Low, Wide::Sub128High)
                };
                let low = self.intern(Node::Wide(low, operands));
                let high = self.intern(Node::Wide(high, operands));
                self.write(state, step, 0, low)?;
                self.write(state, step, 1, high)?;
            }
            O::PushFrame
            | O::PopFrame
            | O::StackAlloc32
            | O::StackFree32
            | O::PushFrameSave
            | O::PopFrameRestore => {
                let direction = polyasm_format::frame::frame(opcode)
                    .ok_or_else(unlifted)?;
                let (bytes, mask) =
                    if opcode.operand_layout() == OperandLayout::TwoU16 {
                        (step.immediate as u64, step.aux)
                    } else {
                        (u64::from(step.aux), 0)
                    };
                let stack = state[slot(Bank::Int, STACK)];
                let extent = self.int(bytes);
                let mem = Mem {
                    bytes: 8,
                    element: Element::Unsigned,
                };
                let reserve =
                    matches!(direction, polyasm_format::frame::Frame::Reserve);
                let base = if reserve {
                    stack
                } else {
                    self.bin(Bin::Add64, stack, extent)
                };
                let mut ordinal = 0_u32;
                for bit in 0..u32::BITS {
                    if mask >> bit & 1 == 0 {
                        continue;
                    }
                    let register = polyasm_format::saved::named(bit)
                        .ok_or_else(unlifted)?;
                    let displacement = polyasm_format::saved::slot(ordinal)
                        .ok_or_else(unlifted)?;
                    let offset = self.int(displacement as u64);
                    let address = self.bin(Bin::Add64, base, offset);
                    let cell = slot(Bank::Int, register.number());
                    if reserve {
                        let value = state[cell];
                        self.emit(
                            when,
                            Kind::Save {
                                mem,
                                address,
                                value,
                            },
                        );
                        self.saved.insert(address, value);
                    } else if let Some(&value) = self.saved.get(&address) {
                        state[cell] = value;
                    } else {
                        let (_, results) = self.results(1);
                        self.emit(
                            when,
                            Kind::Load {
                                mem,
                                address,
                                result: results[0],
                            },
                        );
                        state[cell] = results[0];
                    }
                    ordinal += 1;
                }
                state[slot(Bank::Int, STACK)] = if reserve {
                    self.bin(Bin::Sub64, stack, extent)
                } else {
                    base
                };
            }
            // An operator row lifts as the call of its record it executes.
            O::Call
            | O::Call1
            | O::Call2
            | O::Call3
            | O::Call4
            | O::CallIndirect
            | polyasm_format::operator_rows!() => {
                let callee = if opcode == O::CallIndirect {
                    Callee::Address(self.read(state, step, 0)?)
                } else {
                    let named = match opcode.operand_layout() {
                        OperandLayout::OneRegisterRecord => 1,
                        OperandLayout::TwoRegistersRecord => 2,
                        OperandLayout::ThreeRegistersRecord => 3,
                        OperandLayout::FourRegistersRecord => 4,
                        _ => 0,
                    };
                    let moved = (0..named)
                        .map(|operand| self.read(state, step, operand))
                        .collect::<Result<Vec<_>, _>>()?;
                    for (register, value) in moved.into_iter().enumerate() {
                        state[register] = value;
                    }
                    let record = self
                        .program
                        .callee(Site {
                            record: self.record,
                            index: local,
                        })
                        .ok_or_else(unlifted)?;
                    Callee::Record(record)
                };
                let (_, results) = self.results(FILE as u8);
                let arguments = state[..FILE].to_vec();
                let transparent = match &callee {
                    Callee::Record(record) => {
                        self.transparent.get(record).cloned()
                    }
                    Callee::Address(_) => None,
                };
                self.emit(
                    when,
                    Kind::Call {
                        callee,
                        arguments: arguments.clone(),
                        results: results.clone(),
                    },
                );
                for location in 0..FILE {
                    let kept = preserved(location)
                        || transparent
                            .as_ref()
                            .is_some_and(|kept| kept[location]);
                    state[location] = if kept {
                        arguments[location]
                    } else {
                        results[location]
                    };
                }
            }
            O::CallIndirectHost => {
                let arguments = state[..REGISTERS].to_vec();
                let (_, results) = self.results(16);
                self.emit(
                    when,
                    Kind::Host {
                        ordinal: step.aux,
                        arguments,
                        results: results.clone(),
                    },
                );
                for (register, value) in results.into_iter().enumerate() {
                    state[register] = value;
                }
            }
            O::MemoryCopy | O::MemoryMove => {
                let destination = self.read(state, step, 0)?;
                let source = self.read(state, step, 1)?;
                let bytes = self.read(state, step, 2)?;
                let kind = if opcode == O::MemoryCopy {
                    Kind::Copy {
                        destination,
                        source,
                        bytes,
                    }
                } else {
                    Kind::Move {
                        destination,
                        source,
                        bytes,
                    }
                };
                self.emit(when, kind);
            }
            O::MemoryCopy8 | O::MemoryCopy64 => {
                let destination = self.read(state, step, 0)?;
                let source = self.read(state, step, 1)?;
                let bytes =
                    self.int(if opcode == O::MemoryCopy8 { 8 } else { 64 });
                self.emit(
                    when,
                    Kind::Copy {
                        destination,
                        source,
                        bytes,
                    },
                );
            }
            O::MemorySet => {
                let destination = self.read(state, step, 0)?;
                let byte = self.read(state, step, 1)?;
                let bytes = self.read(state, step, 2)?;
                self.emit(
                    when,
                    Kind::Fill {
                        destination,
                        byte,
                        bytes,
                    },
                );
            }
            O::MemoryCompare => {
                let left = self.read(state, step, 1)?;
                let right = self.read(state, step, 2)?;
                let bytes = self.read(state, step, 3)?;
                let (_, results) = self.results(1);
                self.emit(
                    when,
                    Kind::Compare {
                        left,
                        right,
                        bytes,
                        result: results[0],
                    },
                );
                self.write(state, step, 0, results[0])?;
            }
            O::RuntimeWorkRead
            | O::RuntimeWorkAbort
            | O::RuntimeWorkWake
            | O::RuntimeWorkWakeCurrent
            | O::EpipeRunHost => {
                self.emit(when, Kind::Opaque { opcode });
                for location in writes(step) {
                    let (_, results) = self.results(1);
                    state[location] = results[0];
                }
            }
            _ => return Err(unlifted()),
        }
        Ok(())
    }
}

/// The locations some step of one loop writes.
fn written_by(
    program: &Program,
    shape: &Shape,
    record: u32,
    blocks: &BTreeSet<u32>,
    transparent: &BTreeMap<u32, Vec<bool>>,
) -> Vec<usize> {
    let mut written = vec![false; LOCATIONS];
    for &block in blocks {
        let held = &shape.blocks[block as usize];
        if held.routes.iter().any(Option::is_some) {
            written[ROUTE] = true;
        }
        for local in held.start..held.end {
            if let Some(step) = program.at(shape.first + local) {
                let kept = match step.opcode {
                    Opcode::Call
                    | Opcode::Call1
                    | Opcode::Call2
                    | Opcode::Call3
                    | Opcode::Call4
                    | polyasm_format::operator_rows!() => program
                        .callee(Site {
                            record,
                            index: local,
                        })
                        .and_then(|callee| transparent.get(&callee)),
                    _ => None,
                };
                for location in writes(step) {
                    if kept.is_some_and(|kept| kept[location]) {
                        continue;
                    }
                    written[location] = true;
                }
                // Call rows also move their named registers into place first.
                if kept.is_some() {
                    let named = match step.opcode.operand_layout() {
                        OperandLayout::OneRegisterRecord => 1,
                        OperandLayout::TwoRegistersRecord => 2,
                        OperandLayout::ThreeRegistersRecord => 3,
                        OperandLayout::FourRegistersRecord => 4,
                        _ => 0,
                    };
                    for location in 0..named {
                        written[location] = true;
                    }
                }
            }
        }
    }
    (0..LOCATIONS)
        .filter(|&location| written[location])
        .collect()
}

impl Builder<'_> {
    /// Lifts one region and answers the routes leaving it.
    fn region(
        &mut self,
        region: Option<u32>,
        entry: State,
    ) -> Result<(Vec<(State, V)>, Vec<Route>), Unlifted> {
        let order = self.shape.order(region);
        let joins = self.shape.joins(region, &order);
        let start = order.first().copied().unwrap_or(0);
        let mut incoming: BTreeMap<u32, Vec<(State, V)>> = BTreeMap::new();
        incoming.insert(start, vec![(entry, self.one)]);
        let mut predicate: BTreeMap<u32, V> = BTreeMap::new();
        let mut latches = Vec::new();
        let mut exits = Vec::new();
        for node in order {
            let Some(arrivals) = incoming.remove(&node) else {
                continue;
            };
            let when =
                match joins.get(&node).and_then(|above| predicate.get(above)) {
                    _ if node == start => self.one,
                    Some(&above) => above,
                    None => {
                        let mut any = self.zero;
                        for (_, condition) in &arrivals {
                            any = self.or(any, *condition);
                        }
                        any
                    }
                };
            predicate.insert(node, when);
            // A node running on every path through its dominator chooses
            // among its arrivals by what each edge adds to the dominator's
            // predicate.
            let arrivals = if joins.contains_key(&node) && when != self.one {
                arrivals
                    .into_iter()
                    .map(|(state, condition)| {
                        let local = self.strip(condition, when);
                        (state, local)
                    })
                    .collect()
            } else {
                arrivals
            };
            let state = self.merge(arrivals);
            let routes = match self.shape.child_at(region, node) {
                Some(child) => self.looped(child, state, when)?,
                None => self.block(node, state, when)?,
            };
            for (target, state, condition) in routes {
                if target == RETURN {
                    exits.push((RETURN, state, condition));
                } else if region.is_some() && target == start {
                    latches.push((state, condition));
                } else {
                    match self.shape.node_of(region, target) {
                        Some(next) => incoming
                            .entry(next)
                            .or_default()
                            .push((state, condition)),
                        None => exits.push((target, state, condition)),
                    }
                }
            }
        }
        Ok((latches, exits))
    }

    fn block(
        &mut self,
        block: u32,
        mut state: State,
        when: V,
    ) -> Result<Vec<Route>, Unlifted> {
        let held = self.shape.blocks[block as usize].clone();
        for local in held.start..held.end {
            let step = self
                .program
                .at(self.shape.first + local)
                .ok_or(Unlifted::Operand { at: local })?;
            self.at = self.shape.first + local;
            if local + 1 == held.end && transfers(step.opcode) {
                break;
            }
            self.execute(&mut state, step, local, when)?;
        }
        if held.start == held.end {
            let mut routes = Vec::new();
            for (&(target, edge), route) in
                held.successors.iter().zip(&held.routes)
            {
                let taken = match edge {
                    Edge::Route(position) => {
                        let number = self.int(u64::from(position));
                        let hit = self.bin(Bin::Eq64, state[ROUTE], number);
                        self.and(when, hit)
                    }
                    _ => when,
                };
                let mut leaving = state.clone();
                if let Some(position) = route {
                    leaving[ROUTE] = self.int(u64::from(*position));
                }
                if taken != self.zero {
                    routes.push((target, leaving, taken));
                }
            }
            return Ok(routes);
        }
        let last = self
            .program
            .at(self.shape.first + held.end - 1)
            .ok_or(Unlifted::Operand { at: held.end })?;
        self.at = self.shape.first + held.end - 1;
        match held.ends {
            End::Return => return Ok(vec![(RETURN, state, when)]),
            End::Trap => {
                self.emit(when, Kind::Trap);
                return Ok(Vec::new());
            }
            End::Onward => {}
        }
        let condition = match last.opcode {
            Opcode::BrIf => {
                let value = self.read(&state, last, 0)?;
                let zero = self.zero;
                Some(self.bin(Bin::Ne64, value, zero))
            }
            Opcode::BrIfNot => {
                let value = self.read(&state, last, 0)?;
                let zero = self.zero;
                Some(self.bin(Bin::Eq64, value, zero))
            }
            opcode => match compared(opcode) {
                Some(op) => {
                    let left = self.read(&state, last, 0)?;
                    let right = match opcode.operand_layout() {
                        OperandLayout::TwoRegistersTarget => {
                            self.read(&state, last, 1)?
                        }
                        _ => self.int(constant_operand(last) as u64),
                    };
                    Some(self.bin(op, left, right))
                }
                None => None,
            },
        };
        let index = if last.opcode == Opcode::BrTable32 {
            let value = self.read(&state, last, 0)?;
            Some(self.un(Un::Zext32, value))
        } else {
            None
        };
        let mut routes = Vec::new();
        for (&(target, edge), route) in held.successors.iter().zip(&held.routes)
        {
            let taken = match edge {
                Edge::Route(position) => {
                    let number = self.int(u64::from(position));
                    let hit = self.bin(Bin::Eq64, state[ROUTE], number);
                    self.and(when, hit)
                }
                Edge::Always => when,
                Edge::Taken => {
                    let condition = condition.ok_or(Unlifted::Opcode {
                        opcode: last.opcode,
                        at: self.at,
                    })?;
                    self.and(when, condition)
                }
                Edge::Fallthrough => {
                    let condition = condition.ok_or(Unlifted::Opcode {
                        opcode: last.opcode,
                        at: self.at,
                    })?;
                    let other = self.not(condition);
                    self.and(when, other)
                }
                Edge::Arm(arm) => {
                    let index =
                        index.ok_or(Unlifted::Operand { at: self.at })?;
                    let arm = self.int(u64::from(arm));
                    let hit = self.bin(Bin::Eq64, index, arm);
                    self.and(when, hit)
                }
                Edge::Default(named) => {
                    let index =
                        index.ok_or(Unlifted::Operand { at: self.at })?;
                    let bound = self.int(u64::from(named));
                    let past = self.bin(Bin::Uge64, index, bound);
                    self.and(when, past)
                }
            };
            let mut leaving = state.clone();
            if let Some(position) = route {
                leaving[ROUTE] = self.int(u64::from(*position));
            }
            if taken != self.zero {
                routes.push((target, leaving, taken));
            }
        }
        Ok(routes)
    }

    fn looped(
        &mut self,
        child: u32,
        entry: State,
        when: V,
    ) -> Result<Vec<Route>, Unlifted> {
        let id = self.loops;
        self.loops += 1;
        let scope = id + 1;
        let around = self.open.last().map_or(0, |(scope, _)| *scope);
        self.around.push(around);
        self.depth.push(self.depth[around as usize] + 1);
        let carried = written_by(
            self.program,
            self.shape,
            self.record,
            &self.shape.loops[child as usize].blocks.clone(),
            self.transparent,
        );
        self.open.push((scope, Vec::new()));
        let mut header = entry.clone();
        let mut headers = Vec::with_capacity(carried.len());
        for (index, &location) in carried.iter().enumerate() {
            let atom = self.intern(Node::Header(id, index as u32));
            header[location] = atom;
            headers.push(atom);
        }
        let (latches, exits) = self.region(Some(child), header.clone())?;
        // Every location the iteration leaves changed is carried.
        let carried_set: BTreeSet<usize> = carried.iter().copied().collect();
        for state in latches
            .iter()
            .map(|(state, _)| state)
            .chain(exits.iter().map(|(_, state, _)| state))
        {
            for location in 0..LOCATIONS {
                if !carried_set.contains(&location)
                    && state[location] != header[location]
                {
                    return Err(Unlifted::Carried { at: self.at });
                }
            }
        }
        let mut continues = self.zero;
        for (_, condition) in &latches {
            continues = self.or(continues, *condition);
        }
        let merged = if latches.is_empty() {
            header.clone()
        } else {
            self.merge(latches)
        };
        let nexts: Vec<V> =
            carried.iter().map(|&location| merged[location]).collect();
        let loop_exits: Vec<LoopExit> = exits
            .iter()
            .map(|(_, state, condition)| LoopExit {
                when: *condition,
                values: carried
                    .iter()
                    .map(|&location| state[location])
                    .collect(),
            })
            .collect();
        let (_, body) = self.open.pop().unwrap_or((scope, Vec::new()));
        let leaves: Vec<V> = (0..carried.len())
            .map(|index| self.intern(Node::Exit(id, index as u32)))
            .collect();
        let which = self.intern(Node::Exit(id, u32::MAX));
        let inits: Vec<V> =
            carried.iter().map(|&location| entry[location]).collect();
        let span = self.shape.loops[child as usize]
            .blocks
            .iter()
            .map(|&block| {
                let held = &self.shape.blocks[block as usize];
                (self.shape.first + held.start, self.shape.first + held.end)
            })
            .collect();
        self.emit(
            when,
            Kind::Loop(Box::new(Loop {
                id,
                headers,
                inits,
                body,
                continues,
                nexts,
                exits: loop_exits,
                leaves: leaves.clone(),
                which,
                span,
                locations: carried.clone(),
            })),
        );
        let mut after = entry;
        for (index, &location) in carried.iter().enumerate() {
            after[location] = leaves[index];
        }
        // One route per exit, grouped by target.
        let mut grouped: BTreeMap<u32, V> = BTreeMap::new();
        for (ordinal, (target, _, _)) in exits.iter().enumerate() {
            let number = self.int(ordinal as u64);
            let fired = self.bin(Bin::Eq64, which, number);
            let fired = self.and(when, fired);
            let held = grouped.get(target).copied().unwrap_or(self.zero);
            let joined = self.or(held, fired);
            grouped.insert(*target, joined);
        }
        Ok(grouped
            .into_iter()
            .map(|(target, condition)| (target, after.clone(), condition))
            .collect())
    }
}

/// Lifts one record.
pub fn lift(
    program: &Program,
    record: u32,
    transparent: &BTreeMap<u32, Vec<bool>>,
) -> Result<Region, Unlifted> {
    let function = program
        .function_by_record(record)
        .ok_or(Unlifted::Shape(Unshaped::Empty))?;
    let shape = Shape::read(program, function).map_err(Unlifted::Shape)?;
    let mut builder = Builder {
        program,
        shape: &shape,
        record,
        nodes: Vec::new(),
        index: BTreeMap::new(),
        scope: Vec::new(),
        depth: vec![0],
        around: Vec::new(),
        open: vec![(0, Vec::new())],
        statements: 0,
        loops: 0,
        transparent,
        at: function.first,
        zero: 0,
        one: 0,
        returns: Vec::new(),
        saved: BTreeMap::new(),
    };
    builder.zero = builder.intern(Node::Const(0));
    builder.one = builder.intern(Node::Const(1));
    let mut entry: State = (0..FILE)
        .map(|location| {
            let (bank, register) = register_at(location);
            builder.intern(Node::Entry(bank, register))
        })
        .collect();
    entry.push(builder.zero);
    let (_, exits) = builder.region(None, entry.clone())?;
    let mut returns = Vec::new();
    for (target, state, condition) in exits {
        if target == RETURN {
            returns.push((state, condition));
        }
    }
    builder.returns = returns;
    let returned = std::mem::take(&mut builder.returns);
    let mut values = if returned.is_empty() {
        Vec::new()
    } else {
        builder.merge(returned)
    };
    values.truncate(FILE);
    let transparent = (0..FILE)
        .map(|location| values.get(location) == Some(&entry[location]))
        .collect();
    let body = builder
        .open
        .pop()
        .map(|(_, statements)| statements)
        .unwrap_or_default();
    Ok(Region {
        record,
        nodes: builder.nodes,
        body,
        returns: values,
        transparent,
        zero: builder.zero,
        one: builder.one,
        loops: builder.loops,
        scopes: builder.scope,
        around: builder.around,
    })
}

/// The records `record` calls directly.
pub fn callees(program: &Program, record: u32) -> Vec<u32> {
    let Some(function) = program.function_by_record(record) else {
        return Vec::new();
    };
    let mut found = BTreeSet::new();
    for local in 0..function.count {
        if let Some(step) = program.at(function.first + local)
            && matches!(
                step.opcode,
                Opcode::Call
                    | Opcode::Call1
                    | Opcode::Call2
                    | Opcode::Call3
                    | Opcode::Call4
                    | polyasm_format::operator_rows!()
            )
            && let Some(callee) = program.callee(Site {
                record,
                index: local,
            })
        {
            found.insert(callee);
        }
    }
    found.into_iter().collect()
}

/// Every record of a program lifted callees first, and why each other
/// record answers no lifted form.
pub fn lift_all(
    program: &Program,
) -> (BTreeMap<u32, Region>, BTreeMap<u32, Unlifted>) {
    let records: Vec<u32> = program.records().collect();
    // Callees before callers: a depth-first postorder over the call graph.
    let mut order = Vec::with_capacity(records.len());
    let mut seen = BTreeSet::new();
    for &root in &records {
        if !seen.insert(root) {
            continue;
        }
        let mut stack = vec![(root, callees(program, root), 0_usize)];
        while let Some((record, children, cursor)) = stack.last_mut() {
            if let Some(&child) = children.get(*cursor) {
                *cursor += 1;
                if seen.insert(child) {
                    let grand = callees(program, child);
                    stack.push((child, grand, 0));
                }
            } else {
                order.push(*record);
                stack.pop();
            }
        }
    }
    let mut transparent: BTreeMap<u32, Vec<bool>> = BTreeMap::new();
    let mut regions = BTreeMap::new();
    let mut failures = BTreeMap::new();
    for record in order {
        match lift(program, record, &transparent) {
            Ok(region) => {
                transparent.insert(record, region.transparent.clone());
                regions.insert(record, region);
            }
            Err(why) => {
                failures.insert(record, why);
            }
        }
    }
    (regions, failures)
}
