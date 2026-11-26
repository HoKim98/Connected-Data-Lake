//! Every constant this crate defines.

use core::marker::ConstParamTy;

/// The byte boundary every grid block starts on, and the elements a grid
/// block holds past the count it is built for.
pub const ALIGN: usize = 64;
/// The bytes of the elapsed-nanoseconds word ahead of every answer.
/// The block of the answers of a set work.
pub const ANSWER_BLOCK: usize = 3;
pub const ELAPSED_BYTES: usize = 8;
/// The bytes of one input or output element.
pub const ELEMENT_BYTES: usize = 4;
/// The index the gathers of a set work start at.
pub const GATHER_START: u64 = 13;
/// The step from one index of the gathers of a set work to the next, modulo
/// the count.
pub const GATHER_STRIDE: u64 = 7_919;
/// The scale `v` of every grid `addcmul` and `addcdiv` work.
pub const GRID_SCALE: f64 = 0.5;
/// The seed every grid block counts its levels from.
pub const GRID_SEED: usize = 0;
/// The counts of the grid works.
pub const GRID_SIZES: usize = 11;
/// The bytes of the frame header: count, operation, repeats and scale.
pub const HEADER_BYTES: usize = 32;
/// The block of the indices of the gathers of a set work.
pub const INDEX_BLOCK: usize = 4;
/// The input tensors of one row.
pub const INPUTS: usize = 3;
/// The bits each lane of a set answer turns the lanes before it by.
pub const LANE_TURN: u32 = 7;
/// The period, the step and the offset of the levels of each grid operand:
/// element `i` holds `(i mod period)·step - offset`, so every divisor stays
/// positive and every weight stays between -0.52 and 0.52.
pub const LEVELS: [(u8, f32, f32); INPUTS] = [
    (251, 0.031_25, 3.906_25),
    (127, 0.0625, -0.0625),
    (67, 0.015_625, 0.515_625),
];
/// The byte the searches of a set work look for, which no haystack holds.
pub const NEEDLE: u8 = 0xa5;
/// The operator of each operation word of a row header, from word zero on.
pub const OPERATIONS: [Operator; 5] = [
    Operator::Fma,
    Operator::Addcmul,
    Operator::Addcdiv,
    Operator::Lerp,
    Operator::Clamp,
];
/// The bytes one read of standard input asks for at most.
pub const READ_BYTES: usize = 65_536;
/// How many times a `-1000-x` grid work repeats its operator.
pub const REPEAT: usize = 1_000;
/// The blocks of the operands and of the answers of a set work.
pub const SET_BLOCKS: usize = 4;
/// The steps of the low and of the high byte of the index, the offset and
/// the mask of each block of bytes of a set work: byte `i` holds
/// `(low·i + high·(i >> 8) + offset) & mask`, so the first and the third
/// block match and stay below 128.
pub const SET_BYTES: [(u8, u8, u8, u8); SET_BLOCKS] = [
    (73, 29, 19, 0x7f),
    (151, 29, 7, 0xff),
    (73, 29, 19, 0x7f),
    (0, 0, 0, 0),
];
/// The operand count of each state of the set works.
pub const SET_COUNTS: [usize; SET_SIZES] = [
    0, 1, 8, 13, 64, 100, 1_000, 4_096, 16_384, 262_144, 1_048_576,
];
/// The period and the step of each block of values of a set work: element
/// `i` holds `(i mod period + 1)·step`, so every operand stays positive and
/// finite.
pub const SET_LEVELS: [(u8, f32); SET_BLOCKS] =
    [(251, 0.031_25), (127, 0.0625), (67, 0.015_625), (1, 0.0)];
/// The counts of the set works.
pub const SET_SIZES: usize = 11;
/// The mask that keeps each lane index of a shuffle within its two vectors.
pub const SHUFFLE_LANES: u8 = 31;
/// The elements an unaligned grid work starts past the boundary.
pub const SKEW: usize = 1;
/// The bytes of the widest operand of a set function: the state of the
/// ChaCha double round.
pub const STATE_BYTES: usize = 64;
/// The step between two elements of the first operand of a strided grid
/// work.
pub const STRIDE: usize = 2;
/// The bytes of one vector of the vector set.
pub const VECTOR_BYTES: usize = 16;
/// The bytes of one header word.
pub const WORD_BYTES: usize = 8;
/// The work the guest publishes.
pub const WORK_NAME: &str = "run";
/// The namespace the guest publishes its work under.
pub const WORK_NAMESPACE: &str = "operators";

/// One ternary operator of a row.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ConstParamTy)]
pub enum Operator {
    /// `a·b + c`, rounded once.
    Fma,
    /// `c + (v·a)·b`.
    Addcmul,
    /// `c + (v·a)/b`.
    Addcdiv,
    /// From `a` toward `b` by the weight `c`.
    Lerp,
    /// `a` clamped between `b` and `c`.
    Clamp,
}
