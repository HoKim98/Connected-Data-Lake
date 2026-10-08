//! Running a lifted region over guest memory.
//!
//! Every operation answers the bits the PolyASM machines answer for the row
//! it came from: the same wrapping integer arithmetic, the same IEEE binary32
//! and binary64 operations, the same rounding of every conversion, and the
//! elementary rows through `polytime_core::elementary`, the one meaning every
//! lane shares. A region evaluated here therefore leaves the bytes and the
//! registers its CPU body leaves, which is what lift admission holds it to.

use std::collections::BTreeMap;

use polyasm_format::executable::{AtomicOperation, Opcode};

use crate::consts::lift::eval::{DEPTH, NARROW_SIGN, WIDE_SIGN};
use crate::lift::ir::{
    Bin, Callee, Element, FILE, Kind, Loop, Mem, Node, Region, Stmt, Un, V,
    Wide,
};

/// Why an evaluation stops short of an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A trap statement ran.
    Trap { at: u32 },
    /// A host call or a runtime row ran: its answer is the host's.
    Host { at: u32 },
    /// A read reached a byte outside the memory.
    Unknown { address: u64 },
    /// A call reached a record with no lifted form.
    Unlifted { record: u32 },
    /// A computed call named no record.
    Callee { address: u64 },
    /// A loop iteration ended on no edge.
    Stranded { at: u32 },
    /// The statement budget ran out.
    Budget,
    /// Calls nested past the depth limit.
    Depth,
}

/// The guest memory an evaluation reads and writes.
pub trait Memory {
    fn read(&mut self, at: u64, into: &mut [u8]) -> Result<(), Fault>;
    fn write(&mut self, at: u64, bytes: &[u8]);
}

const fn low(value: u128) -> u32 {
    value as u32
}
const fn word(value: u128) -> u64 {
    value as u64
}
const fn wide(value: u32) -> u128 {
    value as u128
}
const fn held(truth: bool) -> u128 {
    truth as u128
}

fn f32_of(value: u128) -> f32 {
    f32::from_bits(low(value))
}
fn f64_of(value: u128) -> f64 {
    f64::from_bits(word(value))
}
fn of_f32(value: f32) -> u128 {
    wide(value.to_bits())
}
fn of_f64(value: f64) -> u128 {
    u128::from(value.to_bits())
}

fn sign_extended(value: u64, bytes: u32) -> u64 {
    let slack = 64 - 8 * bytes;
    (((value << slack) as i64) >> slack) as u64
}

/// IEEE 754-2019 maximum or minimum: a NaN operand answers NaN and -0 orders
/// below +0.
fn extreme(first: f64, second: f64, larger: bool) -> f64 {
    if first.is_nan() || second.is_nan() {
        return f64::NAN;
    }
    if first == second {
        let negative = if larger {
            first.is_sign_negative() && second.is_sign_negative()
        } else {
            first.is_sign_negative() || second.is_sign_negative()
        };
        return if negative { -first.abs() } else { first.abs() };
    }
    if (first > second) == larger {
        first
    } else {
        second
    }
}

/// Whether a trapping conversion traps on the float `value`.
fn traps(value: f64, wide_destination: bool, signed: bool) -> bool {
    if !value.is_finite() {
        return true;
    }
    let whole = value.trunc();
    match (wide_destination, signed) {
        (false, true) => !(-2_147_483_648.0..=2_147_483_647.0).contains(&whole),
        (false, false) => !(whole > -1.0 && whole <= 4_294_967_295.0),
        (true, true) => {
            !(whole >= -9_223_372_036_854_775_808.0
                && whole < 9_223_372_036_854_775_808.0)
        }
        (true, false) => {
            !(whole > -1.0 && whole < 18_446_744_073_709_551_616.0)
        }
    }
}

/// One single-operand operation over a word.
pub fn unary(op: Un, value: u128) -> Option<u128> {
    let narrow = low(value);
    let whole = word(value);
    Some(match op {
        Un::Zext8 => u128::from(whole as u8),
        Un::Zext16 => u128::from(whole as u16),
        Un::Zext32 => wide(narrow),
        Un::Sext8 => u128::from(sign_extended(whole, 1)),
        Un::Sext16 => u128::from(sign_extended(whole, 2)),
        Un::Sext32 => u128::from(sign_extended(whole, 4)),
        Un::Not32 => wide(!narrow),
        Un::Not64 => u128::from(!whole),
        Un::Neg32 => wide(narrow.wrapping_neg()),
        Un::Neg64 => u128::from(whole.wrapping_neg()),
        Un::Abs32 => wide((narrow as i32).wrapping_abs() as u32),
        Un::Abs64 => u128::from((whole as i64).wrapping_abs() as u64),
        Un::Clz32 => u128::from(narrow.leading_zeros()),
        Un::Clz64 => u128::from(whole.leading_zeros()),
        Un::Ctz32 => u128::from(narrow.trailing_zeros()),
        Un::Ctz64 => u128::from(whole.trailing_zeros()),
        Un::Popcnt32 => u128::from(narrow.count_ones()),
        Un::Popcnt64 => u128::from(whole.count_ones()),
        Un::Bswap16 => u128::from((whole as u16).swap_bytes()),
        Un::Bswap32 => wide(narrow.swap_bytes()),
        Un::Bswap64 => u128::from(whole.swap_bytes()),
        Un::FNeg32 => wide(narrow) ^ u128::from(NARROW_SIGN),
        Un::FNeg64 => u128::from(whole ^ WIDE_SIGN),
        Un::FAbs32 => wide(narrow) & !u128::from(NARROW_SIGN),
        Un::FAbs64 => u128::from(whole & !WIDE_SIGN),
        Un::FSqrt32 => of_f32(f32_of(value).sqrt()),
        Un::FSqrt64 => of_f64(f64_of(value).sqrt()),
        Un::FExp32 => wide(
            wasm_direct_core::math::elementary::exponential(f64::from(f32_of(
                value,
            )))
            .to_bits(),
        ),
        Un::FTrunc32 => of_f32(f32_of(value).trunc()),
        Un::FTrunc64 => of_f64(f64_of(value).trunc()),
        Un::FFloor32 => of_f32(f32_of(value).floor()),
        Un::FFloor64 => of_f64(f64_of(value).floor()),
        Un::FCeil32 => of_f32(f32_of(value).ceil()),
        Un::FCeil64 => of_f64(f64_of(value).ceil()),
        Un::FNearest32 => of_f32(f32_of(value).round_ties_even()),
        Un::FNearest64 => of_f64(f64_of(value).round_ties_even()),
        Un::Elementary(opcode) => {
            u128::from(polytime_core::elementary::unary(opcode, whole)?)
        }
        Un::F32FromF64 => of_f32(f64_of(value) as f32),
        Un::F64FromF32 => of_f64(f64::from(f32_of(value))),
        Un::ToInt {
            wide_source,
            wide_destination,
            signed,
        } => {
            let source = if wide_source {
                f64_of(value)
            } else {
                f64::from(f32_of(value))
            };
            match (wide_destination, signed) {
                (false, true) => wide((source as i32) as u32),
                (false, false) => wide(source as u32),
                (true, true) => u128::from((source as i64) as u64),
                (true, false) => u128::from(source as u64),
            }
        }
        Un::Traps {
            wide_source,
            wide_destination,
            signed,
        } => {
            let source = if wide_source {
                f64_of(value)
            } else {
                f64::from(f32_of(value))
            };
            held(traps(source, wide_destination, signed))
        }
        Un::ToFloat {
            source_bits,
            signed,
            wide_destination,
        } => {
            let cut = if source_bits >= 64 {
                whole
            } else {
                whole & ((1_u64 << source_bits) - 1)
            };
            if signed {
                let integer =
                    sign_extended(cut, u32::from(source_bits) / 8) as i64;
                if wide_destination {
                    of_f64(integer as f64)
                } else {
                    of_f32(integer as f32)
                }
            } else if wide_destination {
                of_f64(cut as f64)
            } else {
                of_f32(cut as f32)
            }
        }
        Un::VSplat8 => {
            let byte = whole as u8;
            u128::from_le_bytes([byte; 16])
        }
        Un::VBitmask8 => {
            let bytes = value.to_le_bytes();
            let mut mask = 0_u128;
            for (index, byte) in bytes.iter().enumerate() {
                if byte & 0x80 != 0 {
                    mask |= 1 << index;
                }
            }
            mask
        }
        Un::VLow => u128::from(whole),
        Un::VExtract {
            bytes,
            lane,
            signed,
        } => {
            let width = u32::from(bytes) * 8;
            let mask = if width >= 128 {
                u128::MAX
            } else {
                (1_u128 << width) - 1
            };
            let cut = value.checked_shr(width * u32::from(lane))? & mask;
            if signed && width < 64 {
                u128::from(sign_extended(cut as u64, u32::from(bytes)))
            } else {
                cut
            }
        }
    })
}

/// One two-operand operation over two words.
pub fn binary(op: Bin, left: u128, right: u128) -> Option<u128> {
    let (narrow, other) = (low(left), low(right));
    let (a, b) = (word(left), word(right));
    let (sa, sb) = (narrow as i32, other as i32);
    let (wa, wb) = (a as i64, b as i64);
    Some(match op {
        Bin::Add32 => wide(narrow.wrapping_add(other)),
        Bin::Add64 => u128::from(a.wrapping_add(b)),
        Bin::Sub32 => wide(narrow.wrapping_sub(other)),
        Bin::Sub64 => u128::from(a.wrapping_sub(b)),
        Bin::Mul32 => wide(narrow.wrapping_mul(other)),
        Bin::Mul64 => u128::from(a.wrapping_mul(b)),
        Bin::And32 => wide(narrow & other),
        Bin::And64 => u128::from(a & b),
        Bin::Or32 => wide(narrow | other),
        Bin::Or64 => u128::from(a | b),
        Bin::Xor32 => wide(narrow ^ other),
        Bin::Xor64 => u128::from(a ^ b),
        Bin::Shl32 => wide(narrow.wrapping_shl(other)),
        Bin::Shl64 => u128::from(a.wrapping_shl(other)),
        Bin::ShrU32 => wide(narrow.wrapping_shr(other)),
        Bin::ShrU64 => u128::from(a.wrapping_shr(other)),
        Bin::ShrS32 => wide(sa.wrapping_shr(other) as u32),
        Bin::ShrS64 => u128::from(wa.wrapping_shr(other) as u64),
        Bin::Rotl32 => wide(narrow.rotate_left(other % 32)),
        Bin::Rotl64 => u128::from(a.rotate_left(other % 64)),
        Bin::Rotr32 => wide(narrow.rotate_right(other % 32)),
        Bin::Rotr64 => u128::from(a.rotate_right(other % 64)),
        Bin::DivU32 => wide(narrow.checked_div(other).unwrap_or(0)),
        Bin::DivU64 => u128::from(a.checked_div(b).unwrap_or(0)),
        Bin::DivS32 => wide(if other == 0 {
            0
        } else {
            sa.wrapping_div(sb) as u32
        }),
        Bin::DivS64 => u128::from(if b == 0 {
            0
        } else {
            wa.wrapping_div(wb) as u64
        }),
        Bin::RemU32 => wide(narrow.checked_rem(other).unwrap_or(0)),
        Bin::RemU64 => u128::from(a.checked_rem(b).unwrap_or(0)),
        Bin::RemS32 => wide(if other == 0 {
            0
        } else {
            sa.wrapping_rem(sb) as u32
        }),
        Bin::RemS64 => u128::from(if b == 0 {
            0
        } else {
            wa.wrapping_rem(wb) as u64
        }),
        Bin::MinU32 => wide(narrow.min(other)),
        Bin::MinU64 => u128::from(a.min(b)),
        Bin::MaxU32 => wide(narrow.max(other)),
        Bin::MaxU64 => u128::from(a.max(b)),
        Bin::MinS32 => wide(if sa < sb { narrow } else { other }),
        Bin::MinS64 => u128::from(if wa < wb { a } else { b }),
        Bin::MaxS32 => wide(if sa > sb { narrow } else { other }),
        Bin::MaxS64 => u128::from(if wa > wb { a } else { b }),
        Bin::Eq16 => held(a as u16 == b as u16),
        Bin::Eq32 => held(narrow == other),
        Bin::Eq64 => held(a == b),
        Bin::Ne16 => held(a as u16 != b as u16),
        Bin::Ne32 => held(narrow != other),
        Bin::Ne64 => held(a != b),
        Bin::Ult32 => held(narrow < other),
        Bin::Ult64 => held(a < b),
        Bin::Ule32 => held(narrow <= other),
        Bin::Ule64 => held(a <= b),
        Bin::Ugt32 => held(narrow > other),
        Bin::Ugt64 => held(a > b),
        Bin::Uge32 => held(narrow >= other),
        Bin::Uge64 => held(a >= b),
        Bin::Slt32 => held(sa < sb),
        Bin::Slt64 => held(wa < wb),
        Bin::Sle32 => held(sa <= sb),
        Bin::Sle64 => held(wa <= wb),
        Bin::Sgt32 => held(sa > sb),
        Bin::Sgt64 => held(wa > wb),
        Bin::Sge32 => held(sa >= sb),
        Bin::Sge64 => held(wa >= wb),
        Bin::MulHiS64 => {
            u128::from(((i128::from(wa) * i128::from(wb)) >> 64) as u64)
        }
        Bin::MulHiU64 => {
            u128::from(((u128::from(a) * u128::from(b)) >> 64) as u64)
        }
        Bin::FAdd32 => of_f32(f32_of(left) + f32_of(right)),
        Bin::FAdd64 => of_f64(f64_of(left) + f64_of(right)),
        Bin::FSub32 => of_f32(f32_of(left) - f32_of(right)),
        Bin::FSub64 => of_f64(f64_of(left) - f64_of(right)),
        Bin::FMul32 => of_f32(f32_of(left) * f32_of(right)),
        Bin::FMul64 => of_f64(f64_of(left) * f64_of(right)),
        Bin::FDiv32 => of_f32(f32_of(left) / f32_of(right)),
        Bin::FDiv64 => of_f64(f64_of(left) / f64_of(right)),
        Bin::FCopySign32 => {
            u128::from((u64::from(narrow) & !NARROW_SIGN) | (b & NARROW_SIGN))
        }
        Bin::FCopySign64 => u128::from((a & !WIDE_SIGN) | (b & WIDE_SIGN)),
        Bin::FEq32 => held(f32_of(left) == f32_of(right)),
        Bin::FEq64 => held(f64_of(left) == f64_of(right)),
        Bin::FNe32 => held(f32_of(left) != f32_of(right)),
        Bin::FNe64 => held(f64_of(left) != f64_of(right)),
        Bin::FLt32 => held(f32_of(left) < f32_of(right)),
        Bin::FLt64 => held(f64_of(left) < f64_of(right)),
        Bin::FLe32 => held(f32_of(left) <= f32_of(right)),
        Bin::FLe64 => held(f64_of(left) <= f64_of(right)),
        Bin::FMax32 => of_f32(extreme(
            f64::from(f32_of(left)),
            f64::from(f32_of(right)),
            true,
        ) as f32),
        Bin::FMax64 => of_f64(extreme(f64_of(left), f64_of(right), true)),
        Bin::FMin32 => of_f32(extreme(
            f64::from(f32_of(left)),
            f64::from(f32_of(right)),
            false,
        ) as f32),
        Bin::FMin64 => of_f64(extreme(f64_of(left), f64_of(right), false)),
        Bin::Elementary(opcode) => {
            u128::from(polytime_core::elementary::binary(opcode, a, b)?)
        }
        Bin::VAnd => left & right,
        Bin::VOr => left | right,
        Bin::VXor => left ^ right,
        Bin::VEq8 => {
            let (x, y) = (left.to_le_bytes(), right.to_le_bytes());
            let mut answer = [0_u8; 16];
            for index in 0..16 {
                if x[index] == y[index] {
                    answer[index] = 0xff;
                }
            }
            u128::from_le_bytes(answer)
        }
        Bin::VLtS8 | Bin::VLeS8 | Bin::VLtU8 | Bin::VLeU8 => {
            let (x, y) = (left.to_le_bytes(), right.to_le_bytes());
            let mut answer = [0_u8; 16];
            for index in 0..16 {
                let held = match op {
                    Bin::VLtS8 => (x[index] as i8) < (y[index] as i8),
                    Bin::VLeS8 => (x[index] as i8) <= (y[index] as i8),
                    Bin::VLtU8 => x[index] < y[index],
                    _ => x[index] <= y[index],
                };
                if held {
                    answer[index] = 0xff;
                }
            }
            u128::from_le_bytes(answer)
        }
        Bin::VShl8 | Bin::VShrU8 | Bin::VShrS8 => {
            let count = u32::try_from(word(right)).ok();
            let mut lanes = left.to_le_bytes();
            for lane in &mut lanes {
                *lane = match op {
                    Bin::VShl8 => {
                        count.and_then(|by| lane.checked_shl(by)).unwrap_or(0)
                    }
                    Bin::VShrU8 => {
                        count.and_then(|by| lane.checked_shr(by)).unwrap_or(0)
                    }
                    _ => count
                        .and_then(|by| (*lane as i8).checked_shr(by))
                        .unwrap_or((*lane as i8) >> 7)
                        as u8,
                };
            }
            u128::from_le_bytes(lanes)
        }
        Bin::VSwizzle8 => {
            let (source, order) = (left.to_le_bytes(), right.to_le_bytes());
            let mut answer = [0_u8; 16];
            for (index, &at) in order.iter().enumerate() {
                if at < 0x80 {
                    answer[index] = source[usize::from(at) % 16];
                }
            }
            u128::from_le_bytes(answer)
        }
        Bin::VInsert { bytes, lane } => {
            let width = u32::from(bytes) * 8;
            let mask = if width >= 128 {
                u128::MAX
            } else {
                (1_u128 << width) - 1
            };
            let shift = width * u32::from(lane);
            let placed = mask.checked_shl(shift)?;
            (left & !placed) | ((right & mask) << shift)
        }
    })
}

fn joined(low: u128, high: u128) -> u128 {
    u128::from(word(low)) | (u128::from(word(high)) << 64)
}

/// One node over the values computed so far.
pub fn computed(node: Node, values: &[u128]) -> u128 {
    let at = |value: V| values[value as usize];
    match node {
        Node::Un(op, a) => unary(op, at(a)).unwrap_or(0),
        Node::Bin(op, a, b) => binary(op, at(a), at(b)).unwrap_or(0),
        Node::Select {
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
            let chosen = if at(condition) & mask != 0 {
                at(taken)
            } else {
                at(other)
            };
            match bits {
                32 => chosen & 0xffff_ffff,
                64 => chosen & u128::from(u64::MAX),
                _ => chosen,
            }
        }
        Node::Madd {
            bits,
            left,
            right,
            addend,
        } => {
            if bits == 32 {
                wide(
                    low(at(left))
                        .wrapping_mul(low(at(right)))
                        .wrapping_add(low(at(addend))),
                )
            } else {
                u128::from(
                    word(at(left))
                        .wrapping_mul(word(at(right)))
                        .wrapping_add(word(at(addend))),
                )
            }
        }
        Node::Wide(op, [a, b, c, d]) => {
            let (left, right) = (joined(at(a), at(b)), joined(at(c), at(d)));
            let answer = match op {
                Wide::Add128Low | Wide::Add128High => left.wrapping_add(right),
                Wide::Sub128Low | Wide::Sub128High => left.wrapping_sub(right),
            };
            match op {
                Wide::Add128Low | Wide::Sub128Low => u128::from(answer as u64),
                Wide::Add128High | Wide::Sub128High => {
                    u128::from((answer >> 64) as u64)
                }
            }
        }
        Node::Const(value) => value,
        _ => 0,
    }
}

/// The value one load answers from its bytes.
pub fn loaded(mem: Mem, bytes: &[u8]) -> u128 {
    let mut full = [0_u8; 16];
    full[..bytes.len()].copy_from_slice(bytes);
    let value = u128::from_le_bytes(full);
    match mem.element {
        Element::Signed => {
            u128::from(sign_extended(value as u64, u32::from(mem.bytes)))
        }
        _ => value,
    }
}

/// The value one atomic read-modify-write leaves.
pub fn folded(
    op: AtomicOperation,
    bytes: u8,
    observed: u64,
    expected: u64,
    source: u64,
) -> u64 {
    let cut = |value: u64| {
        if bytes >= 8 {
            value
        } else {
            value & ((1_u64 << (8 * bytes)) - 1)
        }
    };
    let (expected, source) = (cut(expected), cut(source));
    match op {
        AtomicOperation::Add => observed.wrapping_add(source),
        AtomicOperation::Sub => observed.wrapping_sub(source),
        AtomicOperation::And => observed & source,
        AtomicOperation::Nand => !(observed & source),
        AtomicOperation::Or => observed | source,
        AtomicOperation::Xor => observed ^ source,
        AtomicOperation::Exchange => source,
        AtomicOperation::CompareAndSwap => {
            if observed == expected {
                source
            } else {
                observed
            }
        }
        AtomicOperation::UnsignedMax => observed.max(source),
        AtomicOperation::UnsignedMin => observed.min(source),
        AtomicOperation::SignedMax | AtomicOperation::SignedMin => {
            let left = sign_extended(observed, u32::from(bytes)) as i64;
            let right = sign_extended(source, u32::from(bytes)) as i64;
            let keeps = if op == AtomicOperation::SignedMax {
                left >= right
            } else {
                left <= right
            };
            if keeps { observed } else { source }
        }
        AtomicOperation::Load | AtomicOperation::Store => observed,
    }
}

/// Runs lifted regions against one memory.
pub struct Evaluator<'a> {
    pub regions: &'a BTreeMap<u32, Region>,
    /// The record each program counter begins.
    pub entries: &'a BTreeMap<u32, u32>,
    pub memory: &'a mut dyn Memory,
    /// Statements left before the run stops.
    pub budget: u64,
    pub depth: u32,
    /// Statements run per program index of their step.
    pub counted: Option<&'a mut BTreeMap<u32, u64>>,
}

impl Evaluator<'_> {
    /// Runs `record` with every register of [`FILE`] and answers every
    /// register of [`FILE`] as it returns.
    pub fn call(
        &mut self,
        record: u32,
        arguments: &[u128],
    ) -> Result<Vec<u128>, Fault> {
        let region = self
            .regions
            .get(&record)
            .ok_or(Fault::Unlifted { record })?;
        if self.depth >= DEPTH {
            return Err(Fault::Depth);
        }
        self.depth += 1;
        let mut values = vec![0_u128; region.nodes.len()];
        for (index, node) in region.nodes.iter().enumerate() {
            match *node {
                Node::Const(value) => values[index] = value,
                Node::Entry(bank, register) => {
                    values[index] =
                        arguments[crate::lift::ir::slot(bank, register)]
                }
                _ => {}
            }
        }
        let ran = self.run(region, &region.body, &mut values);
        self.depth -= 1;
        ran?;
        Ok(region
            .returns
            .iter()
            .map(|&value| values[value as usize])
            .collect())
    }

    fn run(
        &mut self,
        region: &Region,
        statements: &[Stmt],
        values: &mut [u128],
    ) -> Result<(), Fault> {
        for statement in statements {
            if let Kind::Def(value) = statement.kind {
                values[value as usize] =
                    computed(region.nodes[value as usize], values);
                continue;
            }
            if values[statement.when as usize] == 0 {
                continue;
            }
            if self.budget == 0 {
                return Err(Fault::Budget);
            }
            self.budget -= 1;
            if let Some(counted) = self.counted.as_deref_mut() {
                *counted.entry(statement.at).or_default() += 1;
            }
            match &statement.kind {
                Kind::Def(_) => {}
                Kind::Load {
                    mem,
                    address,
                    result,
                } => {
                    let mut bytes = [0_u8; 16];
                    let span = usize::from(mem.bytes);
                    self.memory.read(
                        word(values[*address as usize]),
                        &mut bytes[..span],
                    )?;
                    values[*result as usize] = loaded(*mem, &bytes[..span]);
                }
                Kind::Store {
                    mem,
                    address,
                    value,
                }
                | Kind::Save {
                    mem,
                    address,
                    value,
                } => {
                    let bytes = values[*value as usize].to_le_bytes();
                    self.memory.write(
                        word(values[*address as usize]),
                        &bytes[..usize::from(mem.bytes)],
                    );
                }
                Kind::Copy {
                    destination,
                    source,
                    bytes,
                } => {
                    let (to, from, count) = (
                        word(values[*destination as usize]),
                        word(values[*source as usize]),
                        word(values[*bytes as usize]),
                    );
                    let mut byte = [0_u8; 1];
                    for offset in 0..count {
                        self.memory
                            .read(from.wrapping_add(offset), &mut byte)?;
                        self.memory.write(to.wrapping_add(offset), &byte);
                    }
                }
                Kind::Move {
                    destination,
                    source,
                    bytes,
                } => {
                    let (to, from, count) = (
                        word(values[*destination as usize]),
                        word(values[*source as usize]),
                        word(values[*bytes as usize]),
                    );
                    let descending = to > from;
                    let mut byte = [0_u8; 1];
                    for walked in 0..count {
                        let offset = if descending {
                            count - walked - 1
                        } else {
                            walked
                        };
                        self.memory
                            .read(from.wrapping_add(offset), &mut byte)?;
                        self.memory.write(to.wrapping_add(offset), &byte);
                    }
                }
                Kind::Fill {
                    destination,
                    byte,
                    bytes,
                } => {
                    let (to, count) = (
                        word(values[*destination as usize]),
                        word(values[*bytes as usize]),
                    );
                    let filled = [values[*byte as usize] as u8];
                    for offset in 0..count {
                        self.memory.write(to.wrapping_add(offset), &filled);
                    }
                }
                Kind::Compare {
                    left,
                    right,
                    bytes,
                    result,
                } => {
                    let (first, second, count) = (
                        word(values[*left as usize]),
                        word(values[*right as usize]),
                        word(values[*bytes as usize]),
                    );
                    let mut ordering = std::cmp::Ordering::Equal;
                    let (mut one, mut other) = ([0_u8; 1], [0_u8; 1]);
                    for offset in 0..count {
                        self.memory
                            .read(first.wrapping_add(offset), &mut one)?;
                        self.memory
                            .read(second.wrapping_add(offset), &mut other)?;
                        ordering = one[0].cmp(&other[0]);
                        if ordering != std::cmp::Ordering::Equal {
                            break;
                        }
                    }
                    values[*result as usize] = u128::from(match ordering {
                        std::cmp::Ordering::Less => u64::MAX,
                        std::cmp::Ordering::Equal => 0,
                        std::cmp::Ordering::Greater => 1,
                    });
                }
                Kind::Atomic {
                    op,
                    mem,
                    address,
                    expected,
                    source,
                    result,
                } => {
                    let at = word(values[*address as usize]);
                    let span = usize::from(mem.bytes);
                    let mut bytes = [0_u8; 16];
                    self.memory.read(at, &mut bytes[..span])?;
                    let observed = word(loaded(*mem, &bytes[..span]));
                    let next = folded(
                        *op,
                        mem.bytes,
                        observed,
                        word(values[*expected as usize]),
                        word(values[*source as usize]),
                    );
                    self.memory.write(at, &next.to_le_bytes()[..span]);
                    values[*result as usize] = u128::from(observed);
                }
                Kind::Call {
                    callee,
                    arguments,
                    results,
                } => {
                    let record = match callee {
                        Callee::Record(record) => *record,
                        Callee::Address(value) => {
                            let address = word(values[*value as usize]);
                            *self
                                .entries
                                .get(&(address as u32))
                                .ok_or(Fault::Callee { address })?
                        }
                    };
                    let passed: Vec<u128> = arguments
                        .iter()
                        .map(|&value| values[value as usize])
                        .collect();
                    let answered = self.call(record, &passed)?;
                    if answered.len() == FILE {
                        for (result, value) in results.iter().zip(answered) {
                            values[*result as usize] = value;
                        }
                    } else {
                        return Err(Fault::Stranded { at: statement.at });
                    }
                }
                Kind::Host { .. } | Kind::Opaque { .. } => {
                    return Err(Fault::Host { at: statement.at });
                }
                Kind::Loop(looped) => self.looped(region, looped, values)?,
                Kind::Trap => return Err(Fault::Trap { at: statement.at }),
            }
        }
        Ok(())
    }

    fn looped(
        &mut self,
        region: &Region,
        looped: &Loop,
        values: &mut [u128],
    ) -> Result<(), Fault> {
        for (&header, &init) in looped.headers.iter().zip(&looped.inits) {
            values[header as usize] = values[init as usize];
        }
        let mut next = vec![0_u128; looped.nexts.len()];
        loop {
            self.run(region, &looped.body, values)?;
            if values[looped.continues as usize] != 0 {
                for (slot, &value) in next.iter_mut().zip(&looped.nexts) {
                    *slot = values[value as usize];
                }
                for (&header, &value) in looped.headers.iter().zip(&next) {
                    values[header as usize] = value;
                }
                if self.budget == 0 {
                    return Err(Fault::Budget);
                }
                self.budget -= 1;
                continue;
            }
            let taken = looped
                .exits
                .iter()
                .position(|exit| values[exit.when as usize] != 0)
                .ok_or(Fault::Stranded {
                    at: looped.span.first().map_or(0, |span| span.0),
                })?;
            for (&leave, &value) in
                looped.leaves.iter().zip(&looped.exits[taken].values)
            {
                values[leave as usize] = values[value as usize];
            }
            values[looped.which as usize] = taken as u128;
            return Ok(());
        }
    }
}

/// The record each program counter of a program begins.
pub fn entries(
    program: &polytime_core::portable::decode::Program,
) -> BTreeMap<u32, u32> {
    let mut found = BTreeMap::new();
    for record in program.records() {
        if let Some(function) = program.function_by_record(record)
            && function.count > 0
            && let Some(step) = program.at(function.first)
        {
            found.insert(step.pc, record);
        }
    }
    found
}

/// Whether an opcode is one of the elementary rows.
pub fn elementary(opcode: Opcode) -> bool {
    polytime_core::elementary::arity(opcode).is_some()
}

/// The memory of one captured call: the bytes it read first, and every
/// byte an evaluation writes after.
pub struct CapturedMemory {
    pages: BTreeMap<u64, (Box<[u8; 4096]>, [u64; 64], [u64; 64])>,
}

impl CapturedMemory {
    pub fn new(read: &[(u64, Vec<u8>)]) -> Self {
        let mut memory = Self {
            pages: BTreeMap::new(),
        };
        for (at, bytes) in read {
            for (offset, &byte) in bytes.iter().enumerate() {
                let address = at + offset as u64;
                let page = memory.page(address);
                let within = (address % 4096) as usize;
                page.0[within] = byte;
                page.1[within / 64] |= 1 << (within % 64);
            }
        }
        memory
    }

    fn page(
        &mut self,
        address: u64,
    ) -> &mut (Box<[u8; 4096]>, [u64; 64], [u64; 64]) {
        self.pages
            .entry(address / 4096)
            .or_insert_with(|| (Box::new([0; 4096]), [0; 64], [0; 64]))
    }

    /// Every byte written, as runs, with its final value.
    pub fn written(&self) -> Vec<(u64, Vec<u8>)> {
        let mut runs: Vec<(u64, Vec<u8>)> = Vec::new();
        for (&page, (bytes, _, written)) in &self.pages {
            for within in 0..4096_usize {
                if written[within / 64] >> (within % 64) & 1 == 0 {
                    continue;
                }
                let address = page * 4096 + within as u64;
                match runs.last_mut() {
                    Some((start, run))
                        if *start + run.len() as u64 == address =>
                    {
                        run.push(bytes[within])
                    }
                    _ => runs.push((address, vec![bytes[within]])),
                }
            }
        }
        runs
    }
}

impl Memory for CapturedMemory {
    fn read(&mut self, at: u64, into: &mut [u8]) -> Result<(), Fault> {
        for (offset, slot) in into.iter_mut().enumerate() {
            let address = at.wrapping_add(offset as u64);
            let Some((bytes, known, _)) = self.pages.get(&(address / 4096))
            else {
                return Err(Fault::Unknown { address });
            };
            let within = (address % 4096) as usize;
            if known[within / 64] >> (within % 64) & 1 == 0 {
                return Err(Fault::Unknown { address });
            }
            *slot = bytes[within];
        }
        Ok(())
    }

    fn write(&mut self, at: u64, bytes: &[u8]) {
        for (offset, &byte) in bytes.iter().enumerate() {
            let address = at.wrapping_add(offset as u64);
            let page = self.page(address);
            let within = (address % 4096) as usize;
            page.0[within] = byte;
            page.1[within / 64] |= 1 << (within % 64);
            page.2[within / 64] |= 1 << (within % 64);
        }
    }
}

/// What one lift admission found.
#[derive(Clone, Debug)]
pub enum Admitted {
    /// Registers and written bytes equal the CPU body's, bit for bit.
    Equal { statements: u64 },
    /// The evaluation stopped short.
    Faulted(Fault),
    /// Some register differs: its [`FILE`] position, the CPU's value and the
    /// lifted value.
    Register {
        slot: usize,
        cpu: u128,
        lifted: u128,
    },
    /// Some written byte differs or one side wrote a byte the other left.
    Bytes {
        address: u64,
        cpu: Option<u8>,
        lifted: Option<u8>,
    },
}

/// The register files of a capture as [`FILE`] values.
pub(crate) fn file_of(
    registers: &crate::lift::observe::Registers,
) -> Vec<u128> {
    let mut values = vec![0_u128; FILE];
    for (index, &value) in registers
        .ints
        .iter()
        .take(crate::lift::ir::REGISTERS)
        .enumerate()
    {
        values[index] = u128::from(value);
    }
    for (index, &value) in registers
        .floats
        .iter()
        .take(crate::lift::ir::REGISTERS)
        .enumerate()
    {
        values[crate::lift::ir::REGISTERS + index] = u128::from(value);
    }
    for (index, chunk) in registers
        .vectors
        .chunks(16)
        .take(crate::lift::ir::REGISTERS)
        .enumerate()
    {
        let mut bytes = [0_u8; 16];
        bytes[..chunk.len()].copy_from_slice(chunk);
        values[2 * crate::lift::ir::REGISTERS + index] =
            u128::from_le_bytes(bytes);
    }
    values
}

/// Holds the lifted record of one captured call to the CPU body's answer.
pub fn admit(
    capture: &crate::lift::observe::Capture,
    regions: &BTreeMap<u32, Region>,
    entries: &BTreeMap<u32, u32>,
    budget: u64,
) -> Admitted {
    let mut memory = CapturedMemory::new(&capture.read);
    let arguments = file_of(&capture.entry);
    let mut evaluator = Evaluator {
        regions,
        entries,
        memory: &mut memory,
        budget,
        depth: 0,
        counted: None,
    };
    let answered = match evaluator.call(capture.record, &arguments) {
        Ok(answered) => answered,
        Err(fault) => return Admitted::Faulted(fault),
    };
    let statements = budget - evaluator.budget;
    let expected = file_of(&capture.exit);
    for (slot, (&lifted, &cpu)) in answered.iter().zip(&expected).enumerate() {
        let vector = slot >= 2 * crate::lift::ir::REGISTERS;
        if vector && capture.exit.vectors.is_empty() {
            continue;
        }
        if lifted != cpu {
            return Admitted::Register { slot, cpu, lifted };
        }
    }
    // Bytes below the entry stack pointer are the callee's own frame, dead
    // once it returns.
    let entry_stack = capture
        .entry
        .ints
        .get(usize::from(crate::lift::ir::STACK))
        .copied()
        .unwrap_or(0);
    let dead =
        |address: u64| address >= capture.stack_base && address < entry_stack;
    let mut cpu: BTreeMap<u64, u8> = BTreeMap::new();
    for (at, bytes) in &capture.written {
        for (offset, &byte) in bytes.iter().enumerate() {
            let address = at + offset as u64;
            if !dead(address) {
                cpu.insert(address, byte);
            }
        }
    }
    let mut lifted: BTreeMap<u64, u8> = BTreeMap::new();
    for (at, bytes) in memory.written() {
        for (offset, &byte) in bytes.iter().enumerate() {
            let address = at + offset as u64;
            if !dead(address) {
                lifted.insert(address, byte);
            }
        }
    }
    let mut left = cpu.iter().peekable();
    let mut right = lifted.iter().peekable();
    loop {
        match (left.peek(), right.peek()) {
            (None, None) => break,
            (Some(&(&a, &x)), Some(&(&b, &y))) if a == b => {
                if x != y {
                    return Admitted::Bytes {
                        address: a,
                        cpu: Some(x),
                        lifted: Some(y),
                    };
                }
                left.next();
                right.next();
            }
            (Some(&(&a, &x)), Some(&(&b, _))) if a < b => {
                return Admitted::Bytes {
                    address: a,
                    cpu: Some(x),
                    lifted: None,
                };
            }
            (Some(_), Some(&(&b, &y))) => {
                return Admitted::Bytes {
                    address: b,
                    cpu: None,
                    lifted: Some(y),
                };
            }
            (Some(&(&a, &x)), None) => {
                return Admitted::Bytes {
                    address: a,
                    cpu: Some(x),
                    lifted: None,
                };
            }
            (None, Some(&(&b, &y))) => {
                return Admitted::Bytes {
                    address: b,
                    cpu: None,
                    lifted: Some(y),
                };
            }
        }
    }
    Admitted::Equal { statements }
}
