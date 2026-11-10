//! The reference meaning of PolyASM's operator rows, over in-memory
//! descriptors.
//!
//! Every operator row (`Gemm` through `Compact`) reads one descriptor, and
//! [`execute`] answers a descriptor's words over operand bases its caller
//! resolved: the portable body of every row. A guest issues a row through
//! [`super::instruction::Execute`], whose default body and whose PolyASM
//! instruction's fallback are this module's bodies; the host compiles the
//! same source for the interpreter and the host entries, so every lane
//! answers the same bits.
//!
//! The descriptor layout, the encoding codes and the op codes mirror
//! `polyasm_format::operator`, the one statement of them. Every word is a
//! little-endian `u64`, so the descriptor bytes are identical on polyasm,
//! polyasm32 and polyasm64; a guest writes an address as
//! `pointer as usize as u64`.
//!
//! Arithmetic follows the operand encodings: a row whose output is `F64`
//! computes in binary64 and every other row computes in binary32, rounding
//! after each operation, and narrows once into the output encoding with ties
//! to even. Sums run in ascending index order. A scalar attribute is the
//! bits of a binary64 value and a binary32 computation rounds it once.

use super::decoder::Math;
use super::elementary::{Portable, exponential, ln};
use super::instruction as rows;
pub use super::instruction::{Descriptor, Execute};

/// Words one operand record spans.
pub const OPERAND_WORDS: usize = 16;
/// Axes one operand names at most.
pub const RANK: usize = 6;
/// Operand records one descriptor carries at most.
pub const OPERANDS: usize = 8;
/// Attribute words one descriptor carries at most.
pub const ATTRIBUTES: usize = 16;

/// The wire tag of every operator row.
pub mod row {
    pub const GEMM: u16 = 5184;
    pub const GEMM_GROUPED: u16 = 5185;
    pub const CONVOLVE: u16 = 5186;
    pub const POOL: u16 = 5187;
    pub const MAP_UNARY: u16 = 5188;
    pub const MAP_BINARY: u16 = 5189;
    pub const SELECT: u16 = 5190;
    pub const GATED: u16 = 5191;
    pub const NORMALIZE: u16 = 5192;
    pub const SOFTMAX: u16 = 5193;
    pub const REDUCE: u16 = 5194;
    pub const TOP_K: u16 = 5195;
    pub const SCAN: u16 = 5196;
    pub const ROTATE: u16 = 5197;
    pub const GATHER: u16 = 5198;
    pub const SCATTER: u16 = 5199;
    pub const CONVERT: u16 = 5200;
    pub const FILL: u16 = 5201;
    pub const ATTEND: u16 = 5202;
    pub const MAP_TERNARY: u16 = 5203;
    pub const QUANTIZE: u16 = 5204;
    pub const COMPACT: u16 = 5205;
}

/// The wire code of every element encoding.
pub mod code {
    pub const F32: u64 = 1;
    pub const F64: u64 = 2;
    pub const BF16: u64 = 3;
    pub const F16: u64 = 4;
    pub const F8E4M3: u64 = 5;
    pub const F8E5M2: u64 = 6;
    pub const I8: u64 = 7;
    pub const U8: u64 = 8;
    pub const I16: u64 = 9;
    pub const I32: u64 = 10;
    pub const I64: u64 = 11;
    pub const BOOL8: u64 = 12;
    pub const E2M1: u64 = 13;
    pub const E8M0: u64 = 14;
    pub const I4: u64 = 15;
    pub const U4: u64 = 16;
    pub const Q4_0: u64 = 17;
    pub const Q8_0: u64 = 18;
}

/// What a row does with one operand.
pub mod role {
    pub const ABSENT: u64 = 0;
    pub const READ: u64 = 1;
    pub const WRITE: u64 = 2;
    pub const READ_WRITE: u64 = 3;
}

/// The status words an entry answers.
pub mod status {
    /// The operator completed.
    pub const DONE: u64 = 0;
    /// The descriptor names a layout no row reads.
    pub const MALFORMED: u64 = 1;
    /// The descriptor names an encoding or an operation this body answers
    /// nothing for.
    pub const UNANSWERED: u64 = 2;
    /// The operand extents disagree.
    pub const SHAPE: u64 = 3;
    /// An index operand names an element outside its table.
    pub const INDEX: u64 = 4;
    /// An operand run leaves the memory the host lends.
    pub const BOUNDS: u64 = 5;
}

/// The op codes of `MapUnary`.
pub mod unary {
    pub const IDENTITY: u64 = 0;
    pub const NEG: u64 = 1;
    pub const ABS: u64 = 2;
    pub const EXP: u64 = 3;
    pub const EXP2: u64 = 4;
    pub const EXPM1: u64 = 5;
    pub const LOG: u64 = 6;
    pub const LOG2: u64 = 7;
    pub const LOG1P: u64 = 8;
    pub const SQRT: u64 = 9;
    pub const RSQRT: u64 = 10;
    pub const RECIPROCAL: u64 = 11;
    pub const SIGMOID: u64 = 12;
    pub const SILU: u64 = 13;
    pub const TANH: u64 = 14;
    pub const ERF: u64 = 15;
    pub const GELU_ERF: u64 = 16;
    pub const GELU_TANH: u64 = 17;
    pub const RELU: u64 = 18;
    pub const LEAKY_RELU: u64 = 19;
    pub const ELU: u64 = 20;
    pub const SOFTPLUS: u64 = 21;
    pub const HARD_SIGMOID: u64 = 22;
    pub const HARD_SWISH: u64 = 23;
    pub const MISH: u64 = 24;
    pub const SIN: u64 = 25;
    pub const COS: u64 = 26;
    pub const FLOOR: u64 = 27;
    pub const CEIL: u64 = 28;
    pub const ROUND: u64 = 29;
    pub const ROUND_EVEN: u64 = 30;
    pub const TRUNC: u64 = 31;
    pub const POW_SCALAR: u64 = 32;
    pub const CLAMP: u64 = 33;
    pub const AFFINE: u64 = 34;
    pub const NOT: u64 = 35;
    pub const SIGN: u64 = 36;
    pub const SQUARE: u64 = 37;
}

/// The op codes of `MapBinary`.
pub mod binary {
    pub const ADD: u64 = 0;
    pub const SUB: u64 = 1;
    pub const MUL: u64 = 2;
    pub const DIV: u64 = 3;
    pub const MAX: u64 = 4;
    pub const MIN: u64 = 5;
    pub const POW: u64 = 6;
    pub const REMAINDER: u64 = 7;
    pub const FLOOR_DIVIDE: u64 = 8;
    pub const ATAN2: u64 = 9;
    pub const EQ: u64 = 10;
    pub const NE: u64 = 11;
    pub const LT: u64 = 12;
    pub const LE: u64 = 13;
    pub const GT: u64 = 14;
    pub const GE: u64 = 15;
    pub const AND: u64 = 16;
    pub const OR: u64 = 17;
    pub const XOR: u64 = 18;
    pub const SHIFT_LEFT: u64 = 19;
    pub const SHIFT_RIGHT: u64 = 20;
}

/// The activations of `Gated`.
pub mod activation {
    pub const SILU: u64 = 0;
    pub const GELU_ERF: u64 = 1;
    pub const GELU_TANH: u64 = 2;
    pub const SIGMOID: u64 = 3;
    pub const RELU: u64 = 4;
    pub const IDENTITY: u64 = 5;
}

/// The normalisations of `Normalize`.
pub mod norm {
    pub const RMS: u64 = 0;
    pub const LAYER: u64 = 1;
    pub const GROUP: u64 = 2;
}

/// The folds of `Reduce`.
pub mod fold {
    pub const SUM: u64 = 0;
    pub const MEAN: u64 = 1;
    pub const MAX: u64 = 2;
    pub const MIN: u64 = 3;
    pub const PROD: u64 = 4;
    pub const SUM_SQUARES: u64 = 5;
    pub const ANY: u64 = 6;
    pub const ALL: u64 = 7;
    pub const ARG_MAX: u64 = 8;
    pub const ARG_MIN: u64 = 9;
    pub const LOG_SUM_EXP: u64 = 10;
}

/// The running folds of `Scan`.
pub mod running {
    pub const SUM: u64 = 0;
    pub const PROD: u64 = 1;
    pub const MAX: u64 = 2;
    pub const MIN: u64 = 3;
    pub const RECURRENCE: u64 = 4;
}

/// The pair layouts of `Rotate`.
pub mod pairs {
    pub const SPLIT_HALF: u64 = 0;
    pub const INTERLEAVED: u64 = 1;
}

/// The policies of `Gather` for an index outside the table.
pub mod outside {
    pub const ZERO: u64 = 0;
    pub const CLAMP: u64 = 1;
    pub const FAULT: u64 = 2;
}

/// The combine modes of `Scatter`.
pub mod combine {
    pub const ASSIGN: u64 = 0;
    pub const ADD: u64 = 1;
    pub const MAX: u64 = 2;
}

/// The forms of `Gather` and `Scatter`: a take along one axis, or one index
/// per element.
pub mod indexing {
    pub const TAKE: u64 = 0;
    pub const ELEMENTWISE: u64 = 1;
}

/// The forms of `Fill`.
pub mod form {
    pub const CONSTANT: u64 = 0;
    pub const SEQUENCE: u64 = 1;
}

/// The windows of `Pool`.
pub mod pooling {
    pub const MAX: u64 = 0;
    pub const AVERAGE: u64 = 1;
    pub const AVERAGE_COUNT_PAD: u64 = 2;
}

/// The op codes of `MapTernary` over `(a, b, c)` and the scalar `v`.
pub mod ternary {
    /// `a·b + c`, rounded once.
    pub const FMA: u64 = 0;
    /// `addcmul`: `c + (v·a)·b`.
    pub const MUL_ADD: u64 = 1;
    /// `addcdiv`: `c + (v·a)/b`.
    pub const MUL_DIV: u64 = 2;
    /// `lerp(a, b, c)`: from `a` toward `b` by the weight `c`.
    pub const LERP: u64 = 3;
    /// `clamp(a, min = b, max = c)`.
    pub const CLAMP: u64 = 4;
}

/// How `Quantize` forms the scale of each block it computes.
pub mod scaling {
    /// `max|x| / qmax`.
    pub const ABSMAX: u64 = 0;
    /// `(max(0, x) − min(0, x)) / (qmax − qmin)`, with a zero point.
    pub const RANGE: u64 = 1;
    /// The OCP MX shared exponent `2^(⌊log2 max|x|⌋ − ⌊log2 qmax⌋)`.
    pub const EXPONENT: u64 = 2;
}

/// What `Compact` writes for each selected element.
pub mod selecting {
    /// The element's value (`masked_select`).
    pub const VALUES: u64 = 0;
    /// The element's coordinates, one row each (`nonzero`).
    pub const COORDINATES: u64 = 1;
    /// The element's row-major position.
    pub const POSITIONS: u64 = 2;
}

/// One operand record of a descriptor.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Operand {
    /// The guest byte address of element `(0, .., 0)`.
    pub address: u64,
    /// The encoding code, the scale slot plus one in bits 8 to 15, the
    /// rounding in bits 16 to 19 and the zero slot plus one in bits 24 to 31.
    pub encoding: u64,
    /// How many axes the operand names.
    pub rank: u64,
    /// The extent of every axis, outermost first; unused axes hold 1.
    pub extents: [u64; RANK],
    /// The signed stride of every axis, in elements.
    pub strides: [i64; RANK],
    /// What the row does with the operand.
    pub role: u64,
}

impl Operand {
    /// The record of a slot the row leaves empty.
    pub const ABSENT: Self = Self {
        address: 0,
        encoding: 0,
        rank: 0,
        extents: [1; RANK],
        strides: [0; RANK],
        role: role::ABSENT,
    };

    /// A row-major operand over `extents` at `address`.
    #[must_use]
    pub fn dense(
        address: u64,
        encoding: u64,
        extents: &[u64],
        role: u64,
    ) -> Self {
        let mut strides = [0_i64; RANK];
        let mut step = 1_i64;
        for axis in (0..extents.len().min(RANK)).rev() {
            strides[axis] = step;
            step = step.wrapping_mul(extents[axis] as i64);
        }
        Self::strided(
            address,
            encoding,
            extents,
            &strides[..extents.len().min(RANK)],
            role,
        )
    }

    /// An operand over `extents` with the given element strides.
    #[must_use]
    pub fn strided(
        address: u64,
        encoding: u64,
        extents: &[u64],
        strides: &[i64],
        role: u64,
    ) -> Self {
        let rank = extents.len().min(RANK);
        let mut held = Self::ABSENT;
        held.address = address;
        held.encoding = encoding;
        held.rank = rank as u64;
        held.role = role;
        for axis in 0..rank {
            held.extents[axis] = extents[axis];
            held.strides[axis] = strides.get(axis).copied().unwrap_or(0);
        }
        held
    }

    /// This operand with its block scales held by the operand in `slot`.
    #[must_use]
    pub const fn scaled(mut self, slot: u64) -> Self {
        self.encoding = (self.encoding & !0xff00) | ((slot + 1) << 8);
        self
    }

    /// This operand with its block zero points held by the operand in
    /// `slot`: every element reads as `(code − zero) · scale`.
    #[must_use]
    pub const fn zeroed(mut self, slot: u64) -> Self {
        self.encoding = (self.encoding & !0xff00_0000) | ((slot + 1) << 24);
        self
    }

    /// This operand with writes rounded toward zero.
    #[must_use]
    pub const fn truncating(mut self) -> Self {
        self.encoding |= 1 << 16;
        self
    }

    /// The operand's words, in descriptor order.
    #[must_use]
    pub fn words(&self) -> [u64; OPERAND_WORDS] {
        let mut words = [0_u64; OPERAND_WORDS];
        words[0] = self.address;
        words[1] = self.encoding;
        words[2] = self.rank;
        for axis in 0..RANK {
            words[3 + axis] = self.extents[axis];
            words[9 + axis] = self.strides[axis] as u64;
        }
        words[15] = self.role;
        words
    }
}

/// The descriptor of each row. A row's slots past its named operands hold
/// the block scales its operands name.
pub type GemmDescriptor = Descriptor<rows::Gemm, 8, 2>;
pub type GemmGroupedDescriptor = Descriptor<rows::GemmGrouped, 8, 1>;
pub type ConvolveDescriptor = Descriptor<rows::Convolve, 4, 13>;
pub type PoolDescriptor = Descriptor<rows::Pool, 2, 14>;
pub type MapUnaryDescriptor = Descriptor<rows::MapUnary, 3, 3>;
pub type MapBinaryDescriptor = Descriptor<rows::MapBinary, 4, 3>;
pub type SelectDescriptor = Descriptor<rows::Select, 4, 0>;
pub type GatedDescriptor = Descriptor<rows::Gated, 3, 6>;
pub type NormalizeDescriptor = Descriptor<rows::Normalize, 5, 4>;
pub type SoftmaxDescriptor = Descriptor<rows::Softmax, 4, 3>;
pub type ReduceDescriptor = Descriptor<rows::Reduce, 2, 2>;
pub type TopKDescriptor = Descriptor<rows::TopK, 3, 3>;
pub type ScanDescriptor = Descriptor<rows::Scan, 6, 3>;
pub type RotateDescriptor = Descriptor<rows::Rotate, 5, 3>;
pub type GatherDescriptor = Descriptor<rows::Gather, 4, 3>;
pub type ScatterDescriptor = Descriptor<rows::Scatter, 3, 3>;
pub type ConvertDescriptor = Descriptor<rows::Convert, 4, 1>;
pub type FillDescriptor = Descriptor<rows::Fill, 1, 3>;
pub type AttendDescriptor = Descriptor<rows::Attend, 8, 4>;
pub type MapTernaryDescriptor = Descriptor<rows::MapTernary, 5, 3>;
pub type QuantizeDescriptor = Descriptor<rows::Quantize, 5, 4>;
pub type CompactDescriptor = Descriptor<rows::Compact, 4, 2>;

/// The bits of one binary64 scalar attribute.
#[inline]
#[must_use]
pub const fn scalar(value: f64) -> u64 {
    value.to_bits()
}

/// Answers the descriptor `words` over operand bases the caller resolved,
/// dispatching on the row tag the head word names.
///
/// The host's entry: an interpreter or a host entry reads the descriptor out
/// of guest memory, resolves every operand address into the memory it lends,
/// and answers here with the same bodies the guest's own record runs.
///
/// # Safety
///
/// Every base must point at the element `(0, .., 0)` of its operand in
/// memory that holds every element the operand's extents and strides name,
/// writable for an operand the row writes.
pub unsafe fn execute(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let Some(&head) = words.first() else {
        return status::MALFORMED;
    };
    // SAFETY: forwarded from the caller.
    unsafe {
        match head as u16 {
            row::GEMM => gemm_body(words, bases),
            row::GEMM_GROUPED => gemm_grouped_body(words, bases),
            row::CONVOLVE => convolve_body(words, bases),
            row::POOL => pool_body(words, bases),
            row::MAP_UNARY => map_unary_body(words, bases),
            row::MAP_BINARY => map_binary_body(words, bases),
            row::SELECT => select_body(words, bases),
            row::GATED => gated_body(words, bases),
            row::NORMALIZE => normalize_body(words, bases),
            row::SOFTMAX => softmax_body(words, bases),
            row::REDUCE => reduce_body(words, bases),
            row::TOP_K => top_k_body(words, bases),
            row::SCAN => scan_body(words, bases),
            row::ROTATE => rotate_body(words, bases),
            row::GATHER => gather_body(words, bases),
            row::SCATTER => scatter_body(words, bases),
            row::CONVERT => convert_body(words, bases),
            row::FILL => fill_body(words, bases),
            row::ATTEND => attend_body(words, bases),
            row::MAP_TERNARY => map_ternary_body(words, bases),
            row::QUANTIZE => quantize_body(words, bases),
            row::COMPACT => compact_body(words, bases),
            _ => status::MALFORMED,
        }
    }
}

// ---------------------------------------------------------------------------
// Narrow formats. One meaning for every lane: the bodies here are the ones
// `polytime_core::elementary` answers the scalar rows with.
// ---------------------------------------------------------------------------

/// Widens IEEE binary16 bits exactly.
#[must_use]
pub fn half_to_single(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exponent = u32::from((bits >> 10) & 0x1f);
    let mantissa = u32::from(bits & 0x03ff);
    let magnitude = match (exponent, mantissa) {
        (0, 0) => 0,
        (0, _) => {
            let shift = mantissa.leading_zeros() - 21;
            let normal = (mantissa << shift) & 0x03ff;
            ((113 - shift) << 23) | (normal << 13)
        }
        (0x1f, 0) => 0x7f80_0000,
        (0x1f, _) => 0x7f80_0000 | (mantissa << 13),
        _ => ((exponent + 112) << 23) | (mantissa << 13),
    };
    f32::from_bits(sign | magnitude)
}

/// Narrows to IEEE binary16 bits, to nearest with ties to even.
#[must_use]
pub fn single_to_half(value: f32) -> u16 {
    let bits = value.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let magnitude = bits & 0x7fff_ffff;
    if magnitude > 0x7f80_0000 {
        return sign | 0x7e00;
    }
    if magnitude >= 0x4780_0000 {
        return sign | 0x7c00;
    }
    if magnitude < 0x3880_0000 {
        let rounded = f32::from_bits(magnitude) + 0.5;
        return sign | (rounded.to_bits() - 0x3f00_0000) as u16;
    }
    let odd = (magnitude >> 13) & 1;
    let biased = magnitude
        .wrapping_add(((15_u32.wrapping_sub(127)) << 23).wrapping_add(0xfff))
        .wrapping_add(odd);
    sign | (biased >> 13) as u16
}

/// Narrows to bfloat16 bits, to nearest with ties to even; every NaN answers
/// the one quiet NaN `0x7fc0`.
#[must_use]
pub fn single_to_brain(value: f32) -> u16 {
    if value.is_nan() {
        return 0x7fc0;
    }
    let bits = value.to_bits();
    let bias = ((bits >> 16) & 1) + 0x7fff;
    (bits.wrapping_add(bias) >> 16) as u16
}

/// Widens float8 E4M3FN bits exactly: no infinity, and `S.1111.111` is NaN.
#[must_use]
pub fn e4m3_to_single(bits: u8) -> f32 {
    let sign = u32::from(bits & 0x80) << 24;
    let exponent = u32::from((bits >> 3) & 0x0f);
    let mantissa = u32::from(bits & 0x07);
    let magnitude = match (exponent, mantissa) {
        (0x0f, 0x07) => 0x7ff0_0000,
        (0, 0) => 0,
        (0, _) => {
            let shift = mantissa.leading_zeros() - 28;
            let normal = (mantissa << shift) & 0x07;
            ((121 - shift) << 23) | (normal << 20)
        }
        _ => ((exponent + 120) << 23) | (mantissa << 20),
    };
    f32::from_bits(sign | magnitude)
}

/// Narrows to float8 E4M3FN bits, to nearest with ties to even; a magnitude
/// at or above 480 and every NaN answer NaN.
#[must_use]
pub fn single_to_e4m3(value: f32) -> u8 {
    let bits = value.to_bits();
    let sign = ((bits >> 24) & 0x80) as u8;
    let magnitude = bits & 0x7fff_ffff;
    let answer = if magnitude >= 1087 << 20 {
        0x7f
    } else if magnitude < 121 << 23 {
        let denormal = f32::from_bits(141 << 23);
        let rounded = (f32::from_bits(magnitude) + denormal).to_bits();
        rounded.wrapping_sub(141 << 23) as u8
    } else {
        let odd = (magnitude >> 20) & 1;
        let biased = magnitude
            .wrapping_add(
                (7_u32.wrapping_sub(127) << 23).wrapping_add(0x7_ffff),
            )
            .wrapping_add(odd);
        (biased >> 20) as u8
    };
    answer | sign
}

/// Narrows to float8 E5M2 bits, to nearest with ties to even; overflow
/// answers infinity and NaN answers NaN.
#[must_use]
pub fn single_to_e5m2(value: f32) -> u8 {
    let bits = value.to_bits();
    let sign = ((bits >> 24) & 0x80) as u8;
    let magnitude = bits & 0x7fff_ffff;
    let answer = if magnitude >= 143 << 23 {
        if magnitude > 0x7f80_0000 { 0x7f } else { 0x7c }
    } else if magnitude < 113 << 23 {
        let denormal = f32::from_bits(134 << 23);
        let rounded = (f32::from_bits(magnitude) + denormal).to_bits();
        rounded.wrapping_sub(134 << 23) as u8
    } else {
        let odd = (magnitude >> 21) & 1;
        let biased = magnitude
            .wrapping_add(
                (15_u32.wrapping_sub(127) << 23).wrapping_add(0xf_ffff),
            )
            .wrapping_add(odd);
        (biased >> 21) as u8
    };
    answer | sign
}

/// The sixteen values an E2M1 code names, sign bit last.
const E2M1: [f32; 16] = [
    0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0, -0.0, -0.5, -1.0, -1.5, -2.0, -3.0,
    -4.0, -6.0,
];

/// Narrows to the nearest E2M1 code with ties to the even code, saturating
/// at six.
#[must_use]
pub fn single_to_e2m1(value: f32) -> u8 {
    let sign = if value.is_sign_negative() { 8 } else { 0 };
    let magnitude = value.abs();
    if magnitude.is_nan() {
        return 0;
    }
    let mut best = 0_u8;
    for code in 1..8_u8 {
        let level = E2M1[usize::from(code)];
        let held = E2M1[usize::from(best)];
        let distance = (magnitude - level).abs();
        let kept = (magnitude - held).abs();
        if distance < kept || (distance == kept && code & 1 == 0) {
            best = code;
        }
    }
    best | sign
}

// ---------------------------------------------------------------------------
// Operand access.
// ---------------------------------------------------------------------------

/// One operand read out of its record, over the base the caller resolved.
#[derive(Copy, Clone)]
struct View {
    base: *mut u8,
    code: u64,
    scale: Option<usize>,
    zero: Option<usize>,
    role: u64,
    toward_zero: bool,
    rank: usize,
    extents: [usize; RANK],
    strides: [isize; RANK],
}

impl View {
    const EMPTY: Self = Self {
        base: ::core::ptr::null_mut(),
        code: 0,
        scale: None,
        zero: None,
        role: role::ABSENT,
        toward_zero: false,
        rank: 0,
        extents: [1; RANK],
        strides: [0; RANK],
    };

    /// Whether every element reads as its code alone: no block scale and no
    /// zero point.
    #[inline(always)]
    fn bare(&self) -> bool {
        self.scale.is_none() && self.zero.is_none()
    }

    /// The element offset of one index, outermost axis first.
    #[inline(always)]
    fn offset(&self, index: &[usize]) -> isize {
        let mut offset = 0_isize;
        for axis in 0..self.rank {
            offset += index[axis] as isize * self.strides[axis];
        }
        offset
    }

    /// How many elements the view names.
    fn count(&self) -> usize {
        self.extents[..self.rank].iter().product()
    }

    /// Whether the encoding holds an integer and no float, read with no zero
    /// point.
    fn integral(&self) -> bool {
        self.zero.is_none()
            && matches!(
                self.code,
                code::I8
                    | code::U8
                    | code::I16
                    | code::I32
                    | code::I64
                    | code::BOOL8
                    | code::I4
                    | code::U4
            )
    }

    /// Whether the encoding is binary64, which a row computes in.
    fn wide(&self) -> bool {
        self.code == code::F64
    }
}

/// Every operand of one descriptor, plus its attributes.
struct Operands {
    views: [Option<View>; OPERANDS],
    attributes: [u64; ATTRIBUTES],
}

impl Operands {
    /// Reads the descriptor `words` over the resolved `bases`.
    fn read(words: &[u64], bases: &[*mut u8; OPERANDS]) -> Option<Self> {
        let head = *words.first()?;
        let operands = ((head >> 16) & 0xff) as usize;
        let attributes = ((head >> 24) & 0xff) as usize;
        if operands > OPERANDS || attributes > ATTRIBUTES {
            return None;
        }
        if words.len() < 1 + operands * OPERAND_WORDS + attributes {
            return None;
        }
        let mut views = [None; OPERANDS];
        for (slot, held) in views.iter_mut().enumerate().take(operands) {
            let record = &words
                [1 + slot * OPERAND_WORDS..1 + (slot + 1) * OPERAND_WORDS];
            if record[15] == role::ABSENT {
                continue;
            }
            let rank = usize::try_from(record[2]).ok()?;
            if rank > RANK {
                return None;
            }
            let mut view = View::EMPTY;
            view.base = bases[slot];
            view.code = record[1] & 0xff;
            view.scale = match (record[1] >> 8) & 0xff {
                0 => None,
                slot => Some(slot as usize - 1),
            };
            view.zero = match (record[1] >> 24) & 0xff {
                0 => None,
                slot => Some(slot as usize - 1),
            };
            view.role = record[15];
            view.toward_zero = (record[1] >> 16) & 0xf == 1;
            view.rank = rank;
            for axis in 0..rank {
                view.extents[axis] = usize::try_from(record[3 + axis]).ok()?;
                view.strides[axis] = record[9 + axis] as i64 as isize;
            }
            if !matches!(view.code, 1..=18) {
                return None;
            }
            *held = Some(view);
        }
        let mut held = [0_u64; ATTRIBUTES];
        let start = 1 + operands * OPERAND_WORDS;
        held[..attributes].copy_from_slice(&words[start..start + attributes]);
        Some(Self {
            views,
            attributes: held,
        })
    }

    fn get(&self, slot: usize) -> Option<View> {
        self.views[slot]
    }

    fn word(&self, index: usize) -> u64 {
        self.attributes[index]
    }

    fn real(&self, index: usize) -> f64 {
        f64::from_bits(self.attributes[index])
    }
}

/// Reads `N` bytes at a byte offset from a base.
#[inline(always)]
unsafe fn bytes<const N: usize>(base: *const u8, offset: isize) -> [u8; N] {
    // SAFETY: the caller holds the operand's run in readable memory.
    unsafe {
        ::core::ptr::read_unaligned(base.offset(offset).cast::<[u8; N]>())
    }
}

/// Writes `N` bytes at a byte offset from a base.
#[inline(always)]
unsafe fn put<const N: usize>(base: *mut u8, offset: isize, value: [u8; N]) {
    // SAFETY: the caller holds the operand's run in writable memory.
    unsafe {
        ::core::ptr::write_unaligned(
            base.offset(offset).cast::<[u8; N]>(),
            value,
        )
    }
}

/// Decodes the element at `offset` of one encoding, before any block scale.
#[inline(always)]
unsafe fn decode(code: u64, base: *const u8, offset: isize) -> f64 {
    // SAFETY: the caller holds the element in readable memory.
    unsafe {
        match code {
            code::F32 => {
                f64::from(f32::from_le_bytes(bytes::<4>(base, offset * 4)))
            }
            code::F64 => f64::from_le_bytes(bytes::<8>(base, offset * 8)),
            code::BF16 => f64::from(f32::from_bits(
                u32::from(u16::from_le_bytes(bytes::<2>(base, offset * 2)))
                    << 16,
            )),
            code::F16 => f64::from(half_to_single(u16::from_le_bytes(
                bytes::<2>(base, offset * 2),
            ))),
            code::F8E4M3 => {
                f64::from(e4m3_to_single(bytes::<1>(base, offset)[0]))
            }
            code::F8E5M2 => f64::from(half_to_single(
                u16::from(bytes::<1>(base, offset)[0]) << 8,
            )),
            code::I8 => f64::from(i8::from_le_bytes(bytes::<1>(base, offset))),
            code::U8 => f64::from(bytes::<1>(base, offset)[0]),
            code::I16 => {
                f64::from(i16::from_le_bytes(bytes::<2>(base, offset * 2)))
            }
            code::I32 => {
                f64::from(i32::from_le_bytes(bytes::<4>(base, offset * 4)))
            }
            code::I64 => {
                i64::from_le_bytes(bytes::<8>(base, offset * 8)) as f64
            }
            code::BOOL8 => {
                f64::from(u8::from(bytes::<1>(base, offset)[0] != 0))
            }
            code::E2M1 => f64::from(E2M1[usize::from(nibble(base, offset))]),
            code::E8M0 => e8m0_to_double(bytes::<1>(base, offset)[0]),
            code::I4 => f64::from(((nibble(base, offset) << 4) as i8) >> 4),
            code::U4 => f64::from(nibble(base, offset)),
            code::Q4_0 => {
                let block = offset.div_euclid(32) * 18;
                let within = offset.rem_euclid(32);
                let scale =
                    half_to_single(u16::from_le_bytes(bytes::<2>(base, block)));
                let packed = bytes::<1>(base, block + 2 + within % 16)[0];
                let code = if within < 16 {
                    packed & 0x0f
                } else {
                    packed >> 4
                };
                f64::from(f32::from(i16::from(code) - 8) * scale)
            }
            code::Q8_0 => {
                let block = offset.div_euclid(32) * 34;
                let within = offset.rem_euclid(32);
                let scale =
                    half_to_single(u16::from_le_bytes(bytes::<2>(base, block)));
                let value =
                    i8::from_le_bytes(bytes::<1>(base, block + 2 + within));
                f64::from(f32::from(value) * scale)
            }
            _ => f64::NAN,
        }
    }
}

/// Widens OCP E8M0 bits (a power of two, `0xff` NaN) exactly.
#[must_use]
pub fn e8m0_to_double(bits: u8) -> f64 {
    if bits == 0xff {
        f64::NAN
    } else {
        f64::from_bits((u64::from(bits) + 1023 - 127) << 52)
    }
}

/// Narrows a binary64 value to OCP E8M0 bits: its binary exponent, held in
/// `−127..=127`; NaN, zero and negative values take `0xff`.
#[must_use]
pub fn double_to_e8m0(value: f64) -> u8 {
    if value.is_nan() || value <= 0.0 {
        0xff
    } else {
        let field = ((value.to_bits() >> 52) & 0x7ff) as i64 - 1023 + 127;
        field.clamp(0, 254) as u8
    }
}

/// The four-bit code at `offset`, the low nibble carrying the even element.
#[inline(always)]
unsafe fn nibble(base: *const u8, offset: isize) -> u8 {
    // SAFETY: the caller holds the element's byte in readable memory.
    let packed = unsafe { bytes::<1>(base, offset.div_euclid(2))[0] };
    if offset.rem_euclid(2) == 0 {
        packed & 0x0f
    } else {
        packed >> 4
    }
}

/// Decodes one integer element exactly.
#[inline(always)]
unsafe fn decode_integer(code: u64, base: *const u8, offset: isize) -> i64 {
    // SAFETY: the caller holds the element in readable memory.
    unsafe {
        match code {
            code::I8 => i64::from(i8::from_le_bytes(bytes::<1>(base, offset))),
            code::U8 | code::BOOL8 => i64::from(bytes::<1>(base, offset)[0]),
            code::I16 => {
                i64::from(i16::from_le_bytes(bytes::<2>(base, offset * 2)))
            }
            code::I32 => {
                i64::from(i32::from_le_bytes(bytes::<4>(base, offset * 4)))
            }
            code::I64 => i64::from_le_bytes(bytes::<8>(base, offset * 8)),
            code::I4 => i64::from(((nibble(base, offset) << 4) as i8) >> 4),
            code::U4 => i64::from(nibble(base, offset)),
            code => decode(code, base, offset) as i64,
        }
    }
}

/// Encodes one value into the element at `offset`, rounding as the operand
/// states. Answers `false` for an encoding written by blocks alone.
#[inline(always)]
unsafe fn encode(view: &View, offset: isize, value: f64) -> bool {
    let base = view.base;
    // SAFETY: the caller holds the element in writable memory.
    unsafe {
        match view.code {
            code::F32 => put(base, offset * 4, (value as f32).to_le_bytes()),
            code::F64 => put(base, offset * 8, value.to_le_bytes()),
            code::BF16 => put(
                base,
                offset * 2,
                single_to_brain(value as f32).to_le_bytes(),
            ),
            code::F16 => put(
                base,
                offset * 2,
                single_to_half(value as f32).to_le_bytes(),
            ),
            code::F8E4M3 => put(base, offset, [single_to_e4m3(value as f32)]),
            code::F8E5M2 => put(base, offset, [single_to_e5m2(value as f32)]),
            code::BOOL8 => put(base, offset, [u8::from(value != 0.0)]),
            code::I8
            | code::U8
            | code::I16
            | code::I32
            | code::I64
            | code::I4
            | code::U4 => {
                let whole = if view.toward_zero {
                    core::f64::math::trunc(value)
                } else {
                    core::f64::math::round_ties_even(value)
                };
                encode_integer(view, offset, whole as i64);
            }
            code::E2M1 => {
                put_nibble(base, offset, single_to_e2m1(value as f32))
            }
            code::E8M0 => put(base, offset, [double_to_e8m0(value)]),
            _ => return false,
        }
    }
    true
}

/// Encodes one integer into the element at `offset`, wrapping to the width.
#[inline(always)]
unsafe fn encode_integer(view: &View, offset: isize, value: i64) {
    let base = view.base;
    // SAFETY: the caller holds the element in writable memory.
    unsafe {
        match view.code {
            code::I8 | code::U8 => put(base, offset, [value as u8]),
            code::BOOL8 => put(base, offset, [u8::from(value != 0)]),
            code::I16 => put(base, offset * 2, (value as i16).to_le_bytes()),
            code::I32 => put(base, offset * 4, (value as i32).to_le_bytes()),
            code::I64 => put(base, offset * 8, value.to_le_bytes()),
            code::I4 | code::U4 => {
                put_nibble(base, offset, (value as u8) & 0x0f)
            }
            _ => {
                if !encode(view, offset, value as f64) {
                    crate::tracing::warn!(
                        "failed to encode an element of code {}",
                        view.code
                    );
                }
            }
        }
    }
}

/// Writes one four-bit code, keeping the other nibble of its byte.
#[inline(always)]
unsafe fn put_nibble(base: *mut u8, offset: isize, value: u8) {
    let at = offset.div_euclid(2);
    // SAFETY: the caller holds the element's byte in writable memory.
    unsafe {
        let held = bytes::<1>(base, at)[0];
        let next = if offset.rem_euclid(2) == 0 {
            (held & 0xf0) | (value & 0x0f)
        } else {
            (held & 0x0f) | (value << 4)
        };
        put(base, at, [next]);
    }
}

/// Reads one element at a full index, applying the zero point and the block
/// scale chain its encoding word names: `(code − zero) · scale`.
#[inline(always)]
unsafe fn load(operands: &Operands, view: &View, index: &[usize]) -> f64 {
    // SAFETY: forwarded from the caller.
    unsafe {
        let mut value = decode(view.code, view.base, view.offset(index));
        if let Some(slot) = view.zero {
            value -= zero_of(operands, view, slot, index);
        }
        match view.scale {
            None => value,
            Some(slot) => value * scale_of(operands, view, slot, index, 4),
        }
    }
}

/// Writes the row-major elements `first..last` of the operand in `slot` of
/// the descriptor `words`, each read as the bodies read it (its zero point and
/// its block scale chain applied) and narrowed to binary32: the values a
/// binary32 row computes with. Answers nothing for a descriptor that names
/// no such operand.
///
/// # Safety
///
/// As [`execute`]; `into` holds `last − first` writable values.
pub unsafe fn decode_operand(
    words: &[u64],
    bases: &[*mut u8; OPERANDS],
    slot: usize,
    first: usize,
    last: usize,
    into: *mut f32,
) -> Option<()> {
    let operands = Operands::read(words, bases)?;
    let view = operands.get(slot)?;
    let mut index = [0_usize; RANK];
    for (at, position) in (first..last).enumerate() {
        let mut flat = position;
        for axis in (0..view.rank).rev() {
            index[axis] = flat % view.extents[axis].max(1);
            flat /= view.extents[axis].max(1);
        }
        // SAFETY: the caller holds the operand and `into`.
        unsafe {
            into.add(at)
                .write(load(&operands, &view, &index[..view.rank]) as f32)
        };
    }
    Some(())
}

/// The index of the block element that covers one data index: each axis the
/// block operand names divides by the data extent over the block extent,
/// rounded up; the axes past its rank all fall in one block.
#[inline(always)]
fn blocked(data: &View, block: &View, index: &[usize]) -> [usize; RANK] {
    let mut at = [0_usize; RANK];
    for axis in 0..block.rank {
        let extent = block.extents[axis].max(1);
        let data_extent = data.extents.get(axis).copied().unwrap_or(1);
        let size = data_extent.div_ceil(extent).max(1);
        at[axis] = index.get(axis).copied().unwrap_or(0) / size;
    }
    at
}

/// The zero point of one element: the zero operand's element at the block
/// that covers the index.
unsafe fn zero_of(
    operands: &Operands,
    data: &View,
    slot: usize,
    index: &[usize],
) -> f64 {
    let Some(Some(zero)) = operands.views.get(slot) else {
        return f64::NAN;
    };
    let at = blocked(data, zero, index);
    // SAFETY: forwarded from the caller.
    unsafe { decode(zero.code, zero.base, zero.offset(&at[..zero.rank])) }
}

/// The block scale of one element: the scale operand's element at the index
/// divided by the block size of each axis, itself scaled by its own chain.
unsafe fn scale_of(
    operands: &Operands,
    data: &View,
    slot: usize,
    index: &[usize],
    depth: u32,
) -> f64 {
    let Some(Some(scale)) = operands.views.get(slot) else {
        return f64::NAN;
    };
    if depth == 0 {
        return f64::NAN;
    }
    let mut at = [0_usize; RANK];
    for axis in 0..scale.rank {
        let extent = scale.extents[axis].max(1);
        let data_extent = data.extents.get(axis).copied().unwrap_or(1);
        let block = data_extent.div_ceil(extent).max(1);
        at[axis] = index.get(axis).copied().unwrap_or(0) / block;
    }
    // SAFETY: forwarded from the caller.
    unsafe {
        let value = decode(scale.code, scale.base, scale.offset(&at));
        match scale.scale {
            None => value,
            Some(next) => {
                value * scale_of(operands, scale, next, &at, depth - 1)
            }
        }
    }
}

/// Rounds one value to the precision a row computes in.
#[inline(always)]
fn round(value: f64, wide: bool) -> f64 {
    if wide { value } else { f64::from(value as f32) }
}

/// Steps a row-major index over `extents`, answering `false` past the end.
#[inline(always)]
fn advance(index: &mut [usize], extents: &[usize]) -> bool {
    for axis in (0..index.len()).rev() {
        index[axis] += 1;
        if index[axis] < extents[axis] {
            return true;
        }
        index[axis] = 0;
    }
    false
}

/// The index of a broadcasting operand: its own extent of one pins the axis.
#[inline(always)]
fn broadcast(index: &[usize], view: &View, out: &mut [usize; RANK]) {
    for axis in 0..view.rank {
        let source = index
            .get(axis + index.len().saturating_sub(view.rank))
            .copied()
            .unwrap_or(0);
        out[axis] = if view.extents[axis] == 1 { 0 } else { source };
    }
}

// ---------------------------------------------------------------------------
// Elementary functions at the precision a row computes in.
// ---------------------------------------------------------------------------

/// The exponential of a binary64 value, in binary64, by the range
/// reduction the binary32 exponential uses with a longer series.
fn exp64(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    if value > 709.782_712_893_384 {
        return f64::INFINITY;
    }
    if value < -745.133_219_101_941_1 {
        return 0.0;
    }
    let scaled = value * core::f64::consts::LOG2_E;
    let exponent = (scaled + if scaled < 0.0 { -0.5 } else { 0.5 }) as i32;
    let high = 6.931_471_803_691_238e-1;
    let low = 1.908_214_929_270_587_7e-10;
    let reduced =
        (value - f64::from(exponent) * high) - f64::from(exponent) * low;
    let mut term = 1.0;
    let mut sum = 1.0;
    for index in 1..=20 {
        term *= reduced / f64::from(index);
        sum += term;
    }
    let half = exponent / 2;
    let rest = exponent - half;
    sum * f64::from_bits(((half + 1023) as u64) << 52)
        * f64::from_bits(((rest + 1023) as u64) << 52)
}

/// The binary32 exponential every lane answers `Fexp32` with.
#[inline(always)]
fn exp32(value: f32) -> f32 {
    exponential(f64::from(value))
}

/// The hyperbolic tangent, rounded once from binary64.
pub fn tanh64(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    let magnitude = value.abs();
    if magnitude > 22.0 {
        return value.signum();
    }
    if magnitude < 1.0e-9 {
        return value;
    }
    let twice = exp64(-2.0 * magnitude);
    let answer = (1.0 - twice) / (1.0 + twice);
    if value < 0.0 { -answer } else { answer }
}

/// The error function, rounded once from binary64: its Maclaurin series
/// below two and the continued fraction of its complement above.
pub fn erf64(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    let magnitude = value.abs();
    let answer = if magnitude < 2.0 {
        let square = magnitude * magnitude;
        let mut term = magnitude;
        let mut sum = magnitude;
        let mut index = 0.0;
        while term.abs() > 1.0e-17 * sum.abs() {
            index += 1.0;
            term *= -square / index;
            sum += term / (2.0 * index + 1.0);
        }
        sum * core::f64::consts::FRAC_2_SQRT_PI
    } else if magnitude > 6.0 {
        1.0
    } else {
        let mut fraction = 0.0;
        for index in (1..=60).rev() {
            fraction = f64::from(index) / 2.0 / (magnitude + fraction);
        }
        1.0 - exp64(-magnitude * magnitude)
            / (magnitude + fraction)
            / core::f64::math::sqrt(core::f64::consts::PI)
    };
    if value < 0.0 { -answer } else { answer }
}

/// The natural logarithm in binary64 through the binary32 logarithm's
/// reduction.
pub fn ln64(value: f64) -> f64 {
    if value.is_nan() || value < 0.0 {
        return f64::NAN;
    }
    if value == 0.0 {
        return f64::NEG_INFINITY;
    }
    if value.is_infinite() {
        return value;
    }
    let bits = value.to_bits();
    let mut exponent = ((bits >> 52) & 0x7ff) as i64 - 1023;
    let mut mantissa =
        f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023 << 52));
    if exponent == -1023 {
        let normal = value * f64::from_bits((1023 + 64) << 52);
        let bits = normal.to_bits();
        exponent = ((bits >> 52) & 0x7ff) as i64 - 1023 - 64;
        mantissa =
            f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023 << 52));
    }
    if mantissa > core::f64::consts::SQRT_2 {
        mantissa *= 0.5;
        exponent += 1;
    }
    let ratio = (mantissa - 1.0) / (mantissa + 1.0);
    let square = ratio * ratio;
    let mut power = ratio;
    let mut sum = ratio;
    for index in 1..30 {
        power *= square;
        sum += power / f64::from(2 * index + 1);
    }
    2.0 * sum + exponent as f64 * core::f64::consts::LN_2
}

/// Applies one unary operation at a row's precision.
fn unary_value(
    op: u64,
    value: f64,
    first: f64,
    second: f64,
    wide: bool,
) -> Option<f64> {
    let r = |x: f64| round(x, wide);
    let narrow = value as f32;
    let exp = |x: f64| {
        if wide {
            exp64(x)
        } else {
            f64::from(exp32(x as f32))
        }
    };
    let sigmoid = |x: f64| r(1.0 / r(1.0 + exp(-x)));
    Some(match op {
        unary::IDENTITY => value,
        unary::NEG => -value,
        unary::ABS => value.abs(),
        unary::EXP => exp(value),
        unary::EXP2 => r(exp64(value * core::f64::consts::LN_2)),
        unary::EXPM1 => r(if value.abs() < 1.0e-5 {
            value + value * value / 2.0
        } else {
            exp64(value) - 1.0
        }),
        unary::LOG => {
            if wide {
                ln64(value)
            } else {
                f64::from(ln(narrow))
            }
        }
        unary::LOG2 => r(ln64(value) / core::f64::consts::LN_2),
        unary::LOG1P => r(if value.abs() < 1.0e-5 {
            value - value * value / 2.0
        } else {
            ln64(1.0 + value)
        }),
        unary::SQRT => r(core::f64::math::sqrt(value)),
        unary::RSQRT => r(1.0 / r(core::f64::math::sqrt(value))),
        unary::RECIPROCAL => r(1.0 / value),
        unary::SIGMOID => sigmoid(value),
        unary::SILU => {
            let beta = if first == 0.0 { 1.0 } else { first };
            let scaled = if beta == 1.0 { value } else { r(beta * value) };
            r(value / r(1.0 + exp(-scaled)))
        }
        unary::TANH => r(tanh64(value)),
        unary::ERF => r(erf64(value)),
        unary::GELU_ERF => {
            let inner = r(erf64(r(value * core::f64::consts::FRAC_1_SQRT_2)));
            r(r(0.5 * value) * r(1.0 + inner))
        }
        unary::GELU_TANH => {
            let cube = r(r(value * value) * value);
            let inner =
                r(0.797_884_560_802_865_4 * r(value + r(0.044_715 * cube)));
            r(r(0.5 * value) * r(1.0 + r(tanh64(inner))))
        }
        unary::RELU => {
            if value > 0.0 {
                value
            } else if value.is_nan() {
                value
            } else {
                0.0
            }
        }
        unary::LEAKY_RELU => {
            if value >= 0.0 {
                value
            } else {
                r(first * value)
            }
        }
        unary::ELU => {
            if value > 0.0 {
                value
            } else {
                r(first * r(exp(value) - 1.0))
            }
        }
        unary::SOFTPLUS => {
            let beta = if first == 0.0 { 1.0 } else { first };
            let threshold = if second == 0.0 { 20.0 } else { second };
            let scaled = r(beta * value);
            if scaled > threshold {
                value
            } else {
                r(r(ln64(1.0 + exp64(scaled))) / beta)
            }
        }
        unary::HARD_SIGMOID => (r(value / 6.0) + 0.5).clamp(0.0, 1.0),
        unary::HARD_SWISH => {
            r(value * r((r(value + 3.0)).clamp(0.0, 6.0) / 6.0))
        }
        unary::MISH => r(value * r(tanh64(ln64(1.0 + exp64(value))))),
        unary::SIN => {
            if wide {
                value.sin_approx()
            } else {
                f64::from(Portable.sin_cos(narrow).0)
            }
        }
        unary::COS => {
            if wide {
                value.cos_approx()
            } else {
                f64::from(Portable.sin_cos(narrow).1)
            }
        }
        unary::FLOOR => core::f64::math::floor(value),
        unary::CEIL => core::f64::math::ceil(value),
        unary::ROUND => core::f64::math::round(value),
        unary::ROUND_EVEN => core::f64::math::round_ties_even(value),
        unary::TRUNC => core::f64::math::trunc(value),
        unary::POW_SCALAR => {
            // The exponents PyTorch answers by products and roots, in its
            // order of operations; every other exponent through `pow`.
            if first == 2.0 {
                r(value * value)
            } else if first == 1.0 {
                value
            } else if first == 0.0 {
                1.0
            } else if first == 3.0 {
                r(r(value * value) * value)
            } else if first == 0.5 {
                r(core::f64::math::sqrt(value))
            } else if first == -0.5 {
                r(1.0 / r(core::f64::math::sqrt(value)))
            } else if first == -1.0 {
                r(1.0 / value)
            } else if first == -2.0 {
                r(1.0 / r(value * value))
            } else if wide {
                exp64(first * ln64(value))
            } else {
                f64::from(Portable.pow(narrow, first as f32))
            }
        }
        unary::CLAMP => {
            let low = if first.is_nan() {
                value
            } else {
                value.max(first)
            };
            if second.is_nan() {
                low
            } else {
                low.min(second)
            }
        }
        unary::AFFINE => r(r(first * value) + second),
        unary::NOT => f64::from(u8::from(value == 0.0)),
        unary::SIGN => {
            if value > 0.0 {
                1.0
            } else if value < 0.0 {
                -1.0
            } else {
                value
            }
        }
        unary::SQUARE => r(value * value),
        _ => return None,
    })
}

/// Applies one `MapUnary` operation to one value at a row's precision: the
/// meaning every lane answers the row with, one element at a time.
#[must_use]
pub fn unary_scalar(
    op: u64,
    value: f64,
    first: f64,
    second: f64,
    wide: bool,
) -> Option<f64> {
    unary_value(op, value, first, second, wide)
}

/// Applies one `MapBinary` operation to two values at a row's precision:
/// the meaning every lane answers the row with, one pair at a time.
#[must_use]
pub fn binary_scalar(
    op: u64,
    left: f64,
    right: f64,
    alpha: f64,
    wide: bool,
) -> Option<f64> {
    binary_value(op, left, right, alpha, wide)
}

/// Sine and cosine in binary64 by the binary32 reduction's series, for the
/// rows that compute in binary64.
trait Trigonometric {
    fn sin_approx(self) -> f64;
    fn cos_approx(self) -> f64;
}

impl Trigonometric for f64 {
    fn sin_approx(self) -> f64 {
        let (quadrant, reduced) = quarter(self);
        let (sine, cosine) = series(reduced);
        match quadrant {
            0 => sine,
            1 => cosine,
            2 => -sine,
            _ => -cosine,
        }
    }

    fn cos_approx(self) -> f64 {
        let (quadrant, reduced) = quarter(self);
        let (sine, cosine) = series(reduced);
        match quadrant {
            0 => cosine,
            1 => -sine,
            2 => -cosine,
            _ => sine,
        }
    }
}

/// Reduces an angle by quarter turns.
fn quarter(angle: f64) -> (i64, f64) {
    let turns = core::f64::math::round(angle * core::f64::consts::FRAC_2_PI);
    let reduced = angle - turns * core::f64::consts::FRAC_PI_2;
    ((turns as i64).rem_euclid(4), reduced)
}

/// The Taylor series of sine and cosine near zero.
fn series(value: f64) -> (f64, f64) {
    let square = -value * value;
    let mut sine = value;
    let mut cosine = 1.0;
    let mut sin_term = value;
    let mut cos_term = 1.0;
    for index in 1..14 {
        let twice = f64::from(2 * index);
        sin_term *= square / (twice * (twice + 1.0));
        cos_term *= square / (twice * (twice - 1.0));
        sine += sin_term;
        cosine += cos_term;
    }
    (sine, cosine)
}

/// Applies one binary operation at a row's precision.
fn binary_value(
    op: u64,
    left: f64,
    right: f64,
    alpha: f64,
    wide: bool,
) -> Option<f64> {
    let r = |x: f64| round(x, wide);
    let scaled = if alpha == 1.0 {
        right
    } else {
        r(alpha * right)
    };
    Some(match op {
        binary::ADD => r(left + scaled),
        binary::SUB => r(left - scaled),
        binary::MUL => r(left * right),
        binary::DIV => r(left / right),
        binary::MAX => {
            if left.is_nan() || right.is_nan() {
                f64::NAN
            } else {
                left.max(right)
            }
        }
        binary::MIN => {
            if left.is_nan() || right.is_nan() {
                f64::NAN
            } else {
                left.min(right)
            }
        }
        binary::POW => {
            if right == 2.0 {
                r(left * left)
            } else if wide {
                exp64(right * ln64(left))
            } else {
                f64::from(Portable.pow(left as f32, right as f32))
            }
        }
        binary::REMAINDER => {
            let rest = r(left % right);
            if rest != 0.0 && (rest < 0.0) != (right < 0.0) {
                r(rest + right)
            } else {
                rest
            }
        }
        binary::FLOOR_DIVIDE => core::f64::math::floor(r(left / right)),
        binary::ATAN2 => r(left.atan2_approx(right)),
        binary::EQ => f64::from(u8::from(left == right)),
        binary::NE => f64::from(u8::from(left != right)),
        binary::LT => f64::from(u8::from(left < right)),
        binary::LE => f64::from(u8::from(left <= right)),
        binary::GT => f64::from(u8::from(left > right)),
        binary::GE => f64::from(u8::from(left >= right)),
        binary::AND => f64::from(u8::from(left != 0.0 && right != 0.0)),
        binary::OR => f64::from(u8::from(left != 0.0 || right != 0.0)),
        binary::XOR => f64::from(u8::from((left != 0.0) != (right != 0.0))),
        _ => return None,
    })
}

/// Applies one binary operation to two integers exactly.
fn binary_integer(op: u64, left: i64, right: i64) -> Option<i64> {
    Some(match op {
        binary::ADD => left.wrapping_add(right),
        binary::SUB => left.wrapping_sub(right),
        binary::MUL => left.wrapping_mul(right),
        binary::DIV | binary::FLOOR_DIVIDE => {
            if right == 0 {
                return None;
            }
            left.div_euclid(right)
                - i64::from(right < 0 && left.rem_euclid(right) != 0)
        }
        binary::REMAINDER => {
            if right == 0 {
                return None;
            }
            let rest = left % right;
            if rest != 0 && (rest < 0) != (right < 0) {
                rest + right
            } else {
                rest
            }
        }
        binary::MAX => left.max(right),
        binary::MIN => left.min(right),
        binary::EQ => i64::from(left == right),
        binary::NE => i64::from(left != right),
        binary::LT => i64::from(left < right),
        binary::LE => i64::from(left <= right),
        binary::GT => i64::from(left > right),
        binary::GE => i64::from(left >= right),
        binary::AND => left & right,
        binary::OR => left | right,
        binary::XOR => left ^ right,
        binary::SHIFT_LEFT => left.wrapping_shl(right as u32),
        binary::SHIFT_RIGHT => left.wrapping_shr(right as u32),
        _ => return None,
    })
}

/// The four-quadrant arctangent in binary64.
trait Arctangent {
    fn atan2_approx(self, x: f64) -> f64;
}

impl Arctangent for f64 {
    fn atan2_approx(self, x: f64) -> f64 {
        let y = self;
        if y.is_nan() || x.is_nan() {
            return f64::NAN;
        }
        if x == 0.0 && y == 0.0 {
            return if x.is_sign_negative() {
                core::f64::consts::PI.copysign(y)
            } else {
                y
            };
        }
        let (ratio, offset) = if x.abs() >= y.abs() {
            (
                y / x,
                if x < 0.0 {
                    core::f64::consts::PI.copysign(y)
                } else {
                    0.0
                },
            )
        } else {
            (-x / y, core::f64::consts::FRAC_PI_2.copysign(y))
        };
        // atan by argument halving and its series.
        let mut value = ratio;
        let mut doubled = 0;
        while value.abs() > 0.125 {
            value /= 1.0 + core::f64::math::sqrt(1.0 + value * value);
            doubled += 1;
        }
        let square = value * value;
        let mut term = value;
        let mut sum = value;
        for index in 1..20 {
            term *= -square;
            sum += term / f64::from(2 * index + 1);
        }
        sum * f64::from(1_u32 << doubled) + offset
    }
}

// ---------------------------------------------------------------------------
// Bodies.
// ---------------------------------------------------------------------------

/// Reads the descriptor or answers the malformed status.
macro_rules! operands {
    ($words:expr, $bases:expr) => {
        match Operands::read($words, $bases) {
            Some(operands) => operands,
            None => return status::MALFORMED,
        }
    };
}

/// Requires one slot or answers the malformed status.
macro_rules! required {
    ($operands:expr, $slot:expr) => {
        match $operands.get($slot) {
            Some(view) => view,
            None => return status::MALFORMED,
        }
    };
}

/// One byte-aligned float encoding the plain matrix road reads.
trait Element {
    /// Reads the element at `offset` as binary32.
    unsafe fn read(base: *const u8, offset: isize) -> f32;
}

/// Binary32 elements.
struct Single;
/// Bfloat16 elements.
struct Brain;
/// Binary16 elements.
struct Half;

impl Element for Single {
    #[inline(always)]
    unsafe fn read(base: *const u8, offset: isize) -> f32 {
        // SAFETY: the caller holds the element.
        f32::from_le_bytes(unsafe { bytes::<4>(base, offset * 4) })
    }
}

impl Element for Brain {
    #[inline(always)]
    unsafe fn read(base: *const u8, offset: isize) -> f32 {
        // SAFETY: the caller holds the element.
        f32::from_bits(
            u32::from(u16::from_le_bytes(unsafe {
                bytes::<2>(base, offset * 2)
            })) << 16,
        )
    }
}

impl Element for Half {
    #[inline(always)]
    unsafe fn read(base: *const u8, offset: isize) -> f32 {
        // SAFETY: the caller holds the element.
        half_to_single(u16::from_le_bytes(unsafe {
            bytes::<2>(base, offset * 2)
        }))
    }
}

/// How many output columns and how many depth steps one tile of the plain
/// matrix road holds.
const TILE: usize = 64;

/// Where one row of the plain matrix road reads and how far it reaches.
#[derive(Copy, Clone)]
struct Plain {
    a: *const u8,
    a_row: isize,
    a_step: isize,
    b: *const u8,
    b_first: isize,
    b_depth: isize,
    b_column: isize,
    depth: usize,
    lanes: usize,
}

/// Sums one row of A against `lanes` columns of B: one binary32 sum per
/// column in ascending depth, each product `weight · input` rounded once
/// and added once.
///
/// The depth runs in tiles of B held column-innermost, so every column's
/// sum stays an independent chain and the order of each one is the order
/// of the definition.
unsafe fn plain<A: Element, B: Element>(road: Plain, sums: &mut [f32; TILE]) {
    let mut left = [0.0_f32; TILE];
    let mut tile = [[0.0_f32; TILE]; TILE];
    *sums = [0.0; TILE];
    let mut start = 0;
    while start < road.depth {
        let count = TILE.min(road.depth - start);
        for (offset, held) in left[..count].iter_mut().enumerate() {
            // SAFETY: the caller holds every element of A.
            *held = unsafe {
                A::read(
                    road.a,
                    road.a_row + (start + offset) as isize * road.a_step,
                )
            };
        }
        for lane in 0..road.lanes {
            let column = road.b_first
                + lane as isize * road.b_column
                + start as isize * road.b_depth;
            for (offset, row) in tile[..count].iter_mut().enumerate() {
                // SAFETY: the caller holds every element of B.
                row[lane] = unsafe {
                    B::read(road.b, column + offset as isize * road.b_depth)
                };
            }
        }
        for (row, input) in tile[..count].iter().zip(&left[..count]) {
            for (sum, weight) in sums.iter_mut().zip(row) {
                *sum += *weight * *input;
            }
        }
        start += count;
    }
}

/// The plain road over one pair of encodings, and nothing for a pair it
/// reads no binary32 from.
fn road(a: u64, b: u64) -> Option<unsafe fn(Plain, &mut [f32; TILE])> {
    Some(match (a, b) {
        (code::F32, code::F32) => plain::<Single, Single>,
        (code::F32, code::BF16) => plain::<Single, Brain>,
        (code::F32, code::F16) => plain::<Single, Half>,
        (code::BF16, code::F32) => plain::<Brain, Single>,
        (code::BF16, code::BF16) => plain::<Brain, Brain>,
        (code::BF16, code::F16) => plain::<Brain, Half>,
        (code::F16, code::F32) => plain::<Half, Single>,
        (code::F16, code::BF16) => plain::<Half, Brain>,
        (code::F16, code::F16) => plain::<Half, Half>,
        _ => return None,
    })
}

/// The reference body of `Gemm`.
unsafe fn gemm_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let a = required!(operands, 0);
    let b = required!(operands, 1);
    let y = required!(operands, 2);
    let bias = operands.get(3);
    let alpha = if operands.word(0) == 0 {
        1.0
    } else {
        operands.real(0)
    };
    let beta = operands.real(1);
    let rank = y.rank;
    if rank < 2
        || a.rank != rank
        || b.rank != rank
        || bias.is_some_and(|bias| bias.rank != rank)
    {
        return status::SHAPE;
    }
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let k = a.extents[rank - 1];
    if a.extents[rank - 2] != m
        || b.extents[rank - 2] != k
        || b.extents[rank - 1] != n
    {
        return status::SHAPE;
    }
    for axis in 0..rank - 2 {
        for view in [&a, &b] {
            if view.extents[axis] != y.extents[axis] && view.extents[axis] != 1
            {
                return status::SHAPE;
            }
        }
    }
    if a.integral()
        && b.integral()
        && y.integral()
        && a.scale.is_none()
        && b.scale.is_none()
        && alpha == 1.0
        && beta == 0.0
        && bias.is_none_or(|bias| bias.integral() && bias.scale.is_none())
    {
        // SAFETY: forwarded from the caller.
        return unsafe { gemm_exact(&a, &b, &y, bias.as_ref(), k) };
    }
    let wide = y.wide();
    let plain = if wide || !a.bare() || !b.bare() {
        None
    } else {
        road(a.code, b.code)
    };
    let mut batch = [0_usize; RANK];
    let mut index = [0_usize; RANK];
    let mut at = [0_usize; RANK];
    let mut sums = [0.0_f64; TILE];
    let mut sums32 = [0.0_f32; TILE];
    loop {
        for row in 0..m {
            let mut first = 0;
            while first < n {
                let lanes = TILE.min(n - first);
                if let Some(plain) = plain {
                    index[..rank - 2].copy_from_slice(&batch[..rank - 2]);
                    index[rank - 2] = row;
                    index[rank - 1] = 0;
                    broadcast(&index[..rank], &a, &mut at);
                    let a_row = a.offset(&at[..rank]);
                    index[rank - 2] = 0;
                    index[rank - 1] = first;
                    broadcast(&index[..rank], &b, &mut at);
                    let road = Plain {
                        a: a.base,
                        a_row,
                        a_step: a.strides[rank - 1],
                        b: b.base,
                        b_first: b.offset(&at[..rank]),
                        b_depth: b.strides[rank - 2],
                        b_column: b.strides[rank - 1],
                        depth: k,
                        lanes,
                    };
                    // SAFETY: the caller holds every element of A and B.
                    unsafe { plain(road, &mut sums32) };
                    for (sum, held) in sums[..lanes].iter_mut().zip(&sums32) {
                        *sum = f64::from(*held);
                    }
                } else {
                    for (lane, sum) in sums[..lanes].iter_mut().enumerate() {
                        let mut sum32 = 0.0_f32;
                        let mut sum64 = 0.0_f64;
                        for depth in 0..k {
                            index[..rank - 2]
                                .copy_from_slice(&batch[..rank - 2]);
                            index[rank - 2] = row;
                            index[rank - 1] = depth;
                            broadcast(&index[..rank], &a, &mut at);
                            // SAFETY: the caller holds every element of A.
                            let held =
                                unsafe { load(&operands, &a, &at[..rank]) };
                            index[rank - 2] = depth;
                            index[rank - 1] = first + lane;
                            broadcast(&index[..rank], &b, &mut at);
                            // SAFETY: the caller holds every element of B.
                            let weight =
                                unsafe { load(&operands, &b, &at[..rank]) };
                            if wide {
                                sum64 += weight * held;
                            } else {
                                sum32 += (weight as f32) * (held as f32);
                            }
                        }
                        *sum = if wide { sum64 } else { f64::from(sum32) };
                    }
                }
                for (lane, sum) in sums[..lanes].iter().enumerate() {
                    let mut value = *sum;
                    index[..rank - 2].copy_from_slice(&batch[..rank - 2]);
                    index[rank - 2] = row;
                    index[rank - 1] = first + lane;
                    let out = y.offset(&index[..rank]);
                    if alpha != 1.0 {
                        value = round(round(alpha, wide) * value, wide);
                    }
                    if beta != 0.0 {
                        // SAFETY: the caller holds every element of Y.
                        let held = unsafe { decode(y.code, y.base, out) };
                        value = round(
                            value + round(round(beta, wide) * held, wide),
                            wide,
                        );
                    }
                    if let Some(bias) = bias {
                        broadcast(&index[..rank], &bias, &mut at);
                        // SAFETY: the caller holds every element of the bias.
                        let added =
                            unsafe { load(&operands, &bias, &at[..rank]) };
                        value = round(value + added, wide);
                    }
                    // SAFETY: the caller holds every element of Y for writing.
                    if !unsafe { encode(&y, out, value) } {
                        return status::UNANSWERED;
                    }
                }
                first += lanes;
            }
        }
        if !advance(&mut batch[..rank - 2], &y.extents[..rank - 2]) {
            break;
        }
    }
    status::DONE
}

/// `Gemm` over integer factors into an integer output (`torch._int_mm`, the
/// INT8 matrix product of a tensor unit): every sum exact in 64 bits in
/// ascending depth, the bias added exactly, wrapped to the output's width.
unsafe fn gemm_exact(
    a: &View,
    b: &View,
    y: &View,
    bias: Option<&View>,
    k: usize,
) -> u64 {
    let rank = y.rank;
    every(y, |position| {
        let mut index = [0_usize; RANK];
        let mut at = [0_usize; RANK];
        index[..rank].copy_from_slice(position);
        let column = position[rank - 1];
        let mut sum = 0_i64;
        for depth in 0..k {
            index[rank - 1] = depth;
            broadcast(&index[..rank], a, &mut at);
            // SAFETY: the caller holds every element of A.
            let left = unsafe {
                decode_integer(a.code, a.base, a.offset(&at[..rank]))
            };
            index[rank - 2] = depth;
            index[rank - 1] = column;
            broadcast(&index[..rank], b, &mut at);
            // SAFETY: the caller holds every element of B.
            let right = unsafe {
                decode_integer(b.code, b.base, b.offset(&at[..rank]))
            };
            index[rank - 2] = position[rank - 2];
            sum = sum.wrapping_add(left.wrapping_mul(right));
        }
        if let Some(bias) = bias {
            broadcast(position, bias, &mut at);
            // SAFETY: the caller holds every element of the bias.
            sum = sum.wrapping_add(unsafe {
                decode_integer(bias.code, bias.base, bias.offset(&at[..rank]))
            });
        }
        // SAFETY: the caller holds every element of Y for writing.
        unsafe { encode_integer(y, y.offset(position), sum) };
        status::DONE
    })
}

/// The reference body of `GemmGrouped`.
unsafe fn gemm_grouped_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let x = required!(operands, 0);
    let w = required!(operands, 1);
    let route = required!(operands, 2);
    let weight = operands.get(3);
    let y = required!(operands, 4);
    let bias = operands.get(5);
    let per_slot = operands.word(0) == 1;
    if x.rank != 2 || w.rank != 3 || route.rank != 2 {
        return status::SHAPE;
    }
    let (tokens, k) = (x.extents[0], x.extents[1]);
    let (groups, n) = (w.extents[0], w.extents[2]);
    let slots = route.extents[1];
    if w.extents[1] != k || route.extents[0] != tokens {
        return status::SHAPE;
    }
    let wide = y.wide();
    for token in 0..tokens {
        for column in 0..n {
            let mut total = 0.0_f64;
            for slot in 0..slots {
                // SAFETY: the caller holds every element of the route.
                let group = unsafe {
                    decode_integer(
                        route.code,
                        route.base,
                        route.offset(&[token, slot]),
                    )
                };
                let Ok(group) = usize::try_from(group) else {
                    continue;
                };
                if group >= groups {
                    continue;
                }
                let mut sum = 0.0_f64;
                for depth in 0..k {
                    // SAFETY: the caller holds X and W.
                    let (left, right) = unsafe {
                        (
                            load(&operands, &x, &[token, depth]),
                            load(&operands, &w, &[group, depth, column]),
                        )
                    };
                    sum = round(sum + round(left * right, wide), wide);
                }
                if let Some(bias) = bias {
                    // SAFETY: the caller holds the bias.
                    sum = round(
                        sum + unsafe {
                            load(&operands, &bias, &[group, column])
                        },
                        wide,
                    );
                }
                if let Some(weight) = weight {
                    // SAFETY: the caller holds the route weights.
                    sum = round(
                        sum * unsafe {
                            load(&operands, &weight, &[token, slot])
                        },
                        wide,
                    );
                }
                if per_slot {
                    // SAFETY: the caller holds Y for writing.
                    if !unsafe {
                        encode(&y, y.offset(&[token, slot, column]), sum)
                    } {
                        return status::UNANSWERED;
                    }
                } else {
                    total = round(total + sum, wide);
                }
            }
            if !per_slot {
                // SAFETY: the caller holds Y for writing.
                if !unsafe { encode(&y, y.offset(&[token, column]), total) } {
                    return status::UNANSWERED;
                }
            }
        }
    }
    status::DONE
}

/// The spatial attributes `Convolve` and `Pool` share.
struct Window {
    axes: usize,
    kernel: [usize; 3],
    stride: [usize; 3],
    pad: [usize; 3],
    dilation: [usize; 3],
}

impl Window {
    fn read(
        operands: &Operands,
        first: usize,
        kernel: Option<[usize; 3]>,
    ) -> Option<Self> {
        let axes = usize::try_from(operands.word(first)).ok()?;
        if !(1..=3).contains(&axes) {
            return None;
        }
        let field = |offset: usize, axis: usize| {
            usize::try_from(operands.word(offset + axis)).ok()
        };
        let mut window = Self {
            axes,
            kernel: [1; 3],
            stride: [1; 3],
            pad: [0; 3],
            dilation: [1; 3],
        };
        let base = if kernel.is_some() {
            first + 1
        } else {
            first + 4
        };
        for axis in 0..axes {
            if kernel.is_none() {
                window.kernel[axis] = field(first + 1, axis)?.max(1);
            }
            window.stride[axis] = field(base, axis)?.max(1);
            window.pad[axis] = field(base + 3, axis)?;
            window.dilation[axis] = field(base + 6, axis)?.max(1);
        }
        if let Some(kernel) = kernel {
            window.kernel = kernel;
        }
        Some(window)
    }

    /// The input position one output position and one kernel position
    /// reach, and nothing in the padding.
    fn source(
        &self,
        axis: usize,
        out: usize,
        at: usize,
        extent: usize,
    ) -> Option<usize> {
        let position = (out * self.stride[axis] + at * self.dilation[axis])
            .checked_sub(self.pad[axis])?;
        (position < extent).then_some(position)
    }
}

/// The reference body of `Convolve`.
unsafe fn convolve_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let x = required!(operands, 0);
    let w = required!(operands, 1);
    let bias = operands.get(2);
    let y = required!(operands, 3);
    let axes = x.rank.saturating_sub(2);
    let mut kernel = [1_usize; 3];
    for axis in 0..axes.min(3) {
        kernel[axis] = w.extents[2 + axis];
    }
    let Some(window) = Window::read(&operands, 0, Some(kernel)) else {
        return status::MALFORMED;
    };
    let groups = usize::try_from(operands.word(10)).unwrap_or(1).max(1);
    if window.axes != axes || w.rank != x.rank || y.rank != x.rank {
        return status::SHAPE;
    }
    let channels = x.extents[1];
    let outputs = y.extents[1];
    let per_group = channels / groups;
    if w.extents[0] != outputs
        || w.extents[1] != per_group
        || outputs % groups != 0
    {
        return status::SHAPE;
    }
    let wide = y.wide();
    let mut index = [0_usize; RANK];
    let total = y.count();
    for _ in 0..total {
        let (image, output) = (index[0], index[1]);
        let group = output / (outputs / groups);
        let mut sum = 0.0_f64;
        for channel in 0..per_group {
            let mut at = [0_usize; 3];
            loop {
                let mut source = [0_usize; RANK];
                source[0] = image;
                source[1] = group * per_group + channel;
                let mut inside = true;
                for axis in 0..axes {
                    match window.source(
                        axis,
                        index[2 + axis],
                        at[axis],
                        x.extents[2 + axis],
                    ) {
                        Some(position) => source[2 + axis] = position,
                        None => inside = false,
                    }
                }
                if inside {
                    let mut tap = [0_usize; RANK];
                    tap[0] = output;
                    tap[1] = channel;
                    tap[2..2 + axes].copy_from_slice(&at[..axes]);
                    // SAFETY: the caller holds X and W.
                    let (left, right) = unsafe {
                        (
                            load(&operands, &x, &source[..x.rank]),
                            load(&operands, &w, &tap[..w.rank]),
                        )
                    };
                    sum = round(sum + round(left * right, wide), wide);
                }
                if !advance(&mut at[..axes], &window.kernel[..axes]) {
                    break;
                }
            }
        }
        if let Some(bias) = bias {
            // SAFETY: the caller holds the bias.
            sum =
                round(sum + unsafe { load(&operands, &bias, &[output]) }, wide);
        }
        // SAFETY: the caller holds Y for writing.
        if !unsafe { encode(&y, y.offset(&index[..y.rank]), sum) } {
            return status::UNANSWERED;
        }
        if !advance(&mut index[..y.rank], &y.extents[..y.rank]) {
            break;
        }
    }
    status::DONE
}

/// The reference body of `Pool`.
unsafe fn pool_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let x = required!(operands, 0);
    let y = required!(operands, 1);
    let op = operands.word(0);
    let Some(window) = Window::read(&operands, 1, None) else {
        return status::MALFORMED;
    };
    let axes = window.axes;
    if x.rank != axes + 2 || y.rank != x.rank {
        return status::SHAPE;
    }
    let wide = y.wide();
    let volume: usize = window.kernel[..axes].iter().product();
    let mut index = [0_usize; RANK];
    for _ in 0..y.count() {
        let mut at = [0_usize; 3];
        let mut sum = 0.0_f64;
        let mut best = f64::NEG_INFINITY;
        let mut counted = 0_usize;
        loop {
            let mut source = [0_usize; RANK];
            source[0] = index[0];
            source[1] = index[1];
            let mut inside = true;
            for axis in 0..axes {
                match window.source(
                    axis,
                    index[2 + axis],
                    at[axis],
                    x.extents[2 + axis],
                ) {
                    Some(position) => source[2 + axis] = position,
                    None => inside = false,
                }
            }
            if inside {
                // SAFETY: the caller holds X.
                let value = unsafe { load(&operands, &x, &source[..x.rank]) };
                sum = round(sum + value, wide);
                if value > best || value.is_nan() {
                    best = value;
                }
                counted += 1;
            }
            if !advance(&mut at[..axes], &window.kernel[..axes]) {
                break;
            }
        }
        let value = match op {
            pooling::MAX => best,
            pooling::AVERAGE => round(sum / counted.max(1) as f64, wide),
            pooling::AVERAGE_COUNT_PAD => round(sum / volume as f64, wide),
            _ => return status::UNANSWERED,
        };
        // SAFETY: the caller holds Y for writing.
        if !unsafe { encode(&y, y.offset(&index[..y.rank]), value) } {
            return status::UNANSWERED;
        }
        if !advance(&mut index[..y.rank], &y.extents[..y.rank]) {
            break;
        }
    }
    status::DONE
}

/// Walks every element of `y`, handing the index to `each`.
fn every(y: &View, mut each: impl FnMut(&[usize]) -> u64) -> u64 {
    if y.count() == 0 {
        return status::DONE;
    }
    let mut index = [0_usize; RANK];
    loop {
        let answer = each(&index[..y.rank]);
        if answer != status::DONE {
            return answer;
        }
        if !advance(&mut index[..y.rank], &y.extents[..y.rank]) {
            return status::DONE;
        }
    }
}

/// Answers whether `view` broadcasts onto `y`: each extent equal or one.
fn fits(view: &View, y: &View) -> bool {
    view.rank <= y.rank
        && (0..view.rank).all(|axis| {
            let extent = view.extents[axis];
            extent == 1 || extent == y.extents[axis + y.rank - view.rank]
        })
}

/// The reference body of `MapUnary`.
unsafe fn map_unary_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    // SAFETY: forwarded from the caller.
    if let Some(answer) = unsafe { map_unary_direct(&operands) } {
        return answer;
    }
    let x = required!(operands, 0);
    let y = required!(operands, 1);
    let op = operands.word(0);
    let (first, second) = (operands.real(1), operands.real(2));
    if !fits(&x, &y) {
        return status::SHAPE;
    }
    let wide = y.wide() || x.wide();
    let integral = x.integral()
        && y.integral()
        && matches!(
            op,
            unary::IDENTITY
                | unary::NEG
                | unary::ABS
                | unary::NOT
                | unary::SIGN
        );
    let contiguous = x.bare() && x.rank == y.rank && x.extents == y.extents;
    every(&y, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, &x, &mut at);
        let out = y.offset(index);
        if integral {
            // SAFETY: the caller holds X and Y.
            unsafe {
                let value =
                    decode_integer(x.code, x.base, x.offset(&at[..x.rank]));
                let answer = match op {
                    unary::NEG => value.wrapping_neg(),
                    unary::ABS => value.wrapping_abs(),
                    unary::NOT => {
                        if x.code == code::BOOL8 {
                            i64::from(value == 0)
                        } else {
                            !value
                        }
                    }
                    unary::SIGN => value.signum(),
                    _ => value,
                };
                encode_integer(&y, out, answer);
            }
            return status::DONE;
        }
        // SAFETY: the caller holds X.
        let value = unsafe {
            if contiguous {
                decode(x.code, x.base, x.offset(&at[..x.rank]))
            } else {
                load(&operands, &x, &at[..x.rank])
            }
        };
        let value = round(value, wide);
        let Some(answer) = unary_value(op, value, first, second, wide) else {
            return status::UNANSWERED;
        };
        // SAFETY: the caller holds Y for writing.
        if unsafe { encode(&y, out, answer) } {
            status::DONE
        } else {
            status::UNANSWERED
        }
    })
}

/// The reference body of `MapBinary`.
unsafe fn map_binary_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let a = required!(operands, 0);
    let b = operands.get(1);
    let y = required!(operands, 2);
    let op = operands.word(0);
    let constant = operands.real(1);
    let alpha = if operands.word(2) == 0 {
        1.0
    } else {
        operands.real(2)
    };
    if !fits(&a, &y) || b.is_some_and(|b| !fits(&b, &y)) {
        return status::SHAPE;
    }
    let wide = y.wide() || a.wide() || b.is_some_and(|b| b.wide());
    let integral = a.integral()
        && b.is_none_or(|b| b.integral())
        && alpha == 1.0
        && (y.integral()
            || matches!(
                op,
                binary::EQ
                    | binary::NE
                    | binary::LT
                    | binary::LE
                    | binary::GT
                    | binary::GE
            ));
    every(&y, |index| {
        let mut at = [0_usize; RANK];
        let out = y.offset(index);
        broadcast(index, &a, &mut at);
        if integral {
            // SAFETY: the caller holds A, B and Y.
            unsafe {
                let left =
                    decode_integer(a.code, a.base, a.offset(&at[..a.rank]));
                let right = match b {
                    Some(b) => {
                        broadcast(index, &b, &mut at);
                        decode_integer(b.code, b.base, b.offset(&at[..b.rank]))
                    }
                    None => constant as i64,
                };
                let Some(answer) = binary_integer(op, left, right) else {
                    return status::UNANSWERED;
                };
                encode_integer(&y, out, answer);
            }
            return status::DONE;
        }
        // SAFETY: the caller holds A and B.
        let left = round(unsafe { load(&operands, &a, &at[..a.rank]) }, wide);
        let right = match b {
            Some(b) => {
                broadcast(index, &b, &mut at);
                // SAFETY: as above.
                round(unsafe { load(&operands, &b, &at[..b.rank]) }, wide)
            }
            None => round(constant, wide),
        };
        let Some(answer) =
            binary_value(op, left, right, round(alpha, wide), wide)
        else {
            return status::UNANSWERED;
        };
        // SAFETY: the caller holds Y for writing.
        if unsafe { encode(&y, out, answer) } {
            status::DONE
        } else {
            status::UNANSWERED
        }
    })
}

/// The reference body of `Select`.
unsafe fn select_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let c = required!(operands, 0);
    let a = required!(operands, 1);
    let b = required!(operands, 2);
    let y = required!(operands, 3);
    if !fits(&c, &y) || !fits(&a, &y) || !fits(&b, &y) {
        return status::SHAPE;
    }
    let integral = a.integral() && b.integral() && y.integral();
    every(&y, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, &c, &mut at);
        // SAFETY: the caller holds every operand.
        unsafe {
            let chosen =
                if decode(c.code, c.base, c.offset(&at[..c.rank])) != 0.0 {
                    a
                } else {
                    b
                };
            broadcast(index, &chosen, &mut at);
            let out = y.offset(index);
            if integral {
                encode_integer(
                    &y,
                    out,
                    decode_integer(
                        chosen.code,
                        chosen.base,
                        chosen.offset(&at[..chosen.rank]),
                    ),
                );
                status::DONE
            } else if encode(
                &y,
                out,
                load(&operands, &chosen, &at[..chosen.rank]),
            ) {
                status::DONE
            } else {
                status::UNANSWERED
            }
        }
    })
}

/// The reference body of `Gated`.
unsafe fn gated_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    // SAFETY: forwarded from the caller.
    if let Some(answer) = unsafe { gated_direct(&operands) } {
        return answer;
    }
    let g = required!(operands, 0);
    let u = required!(operands, 1);
    let y = required!(operands, 2);
    let act = operands.word(0);
    let beta = if operands.word(1) == 0 {
        1.0
    } else {
        operands.real(1)
    };
    let (g_max, u_min, u_max) =
        (operands.real(2), operands.real(3), operands.real(4));
    let offset = operands.real(5);
    if !fits(&g, &y) || !fits(&u, &y) {
        return status::SHAPE;
    }
    let wide = y.wide();
    every(&y, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, &g, &mut at);
        // SAFETY: the caller holds G.
        let mut gate =
            round(unsafe { load(&operands, &g, &at[..g.rank]) }, wide);
        broadcast(index, &u, &mut at);
        // SAFETY: the caller holds U.
        let mut up = round(unsafe { load(&operands, &u, &at[..u.rank]) }, wide);
        if !g_max.is_nan() {
            gate = gate.min(round(g_max, wide));
        }
        if !u_min.is_nan() {
            up = up.max(round(u_min, wide));
        }
        if !u_max.is_nan() {
            up = up.min(round(u_max, wide));
        }
        let activated = match act {
            activation::SILU => {
                let scaled = if beta == 1.0 {
                    gate
                } else {
                    round(round(beta, wide) * gate, wide)
                };
                let exp = if wide {
                    exp64(-scaled)
                } else {
                    f64::from(exp32(-(scaled as f32)))
                };
                round(gate / round(1.0 + exp, wide), wide)
            }
            activation::GELU_ERF => {
                unary_value(unary::GELU_ERF, gate, 0.0, 0.0, wide)
                    .unwrap_or(f64::NAN)
            }
            activation::GELU_TANH => {
                unary_value(unary::GELU_TANH, gate, 0.0, 0.0, wide)
                    .unwrap_or(f64::NAN)
            }
            activation::SIGMOID => {
                unary_value(unary::SIGMOID, gate, 0.0, 0.0, wide)
                    .unwrap_or(f64::NAN)
            }
            activation::RELU => {
                if gate > 0.0 {
                    gate
                } else {
                    0.0
                }
            }
            activation::IDENTITY => gate,
            _ => return status::UNANSWERED,
        };
        let value = if offset != 0.0 {
            round(up + round(offset, wide), wide)
        } else {
            up
        };
        // SAFETY: the caller holds Y for writing.
        if unsafe {
            encode(&y, y.offset(index), round(activated * value, wide))
        } {
            status::DONE
        } else {
            status::UNANSWERED
        }
    })
}

/// Walks every row of the innermost axis of `view`, handing the outer index.
fn rows(view: &View, mut each: impl FnMut(&mut [usize; RANK]) -> u64) -> u64 {
    if view.rank == 0 {
        return status::SHAPE;
    }
    if view.count() == 0 {
        return status::DONE;
    }
    let outer = view.rank - 1;
    let mut index = [0_usize; RANK];
    loop {
        let answer = each(&mut index);
        if answer != status::DONE {
            return answer;
        }
        index[outer] = 0;
        if !advance(&mut index[..outer], &view.extents[..outer]) {
            return status::DONE;
        }
    }
}

/// The reference body of `Normalize`.
unsafe fn normalize_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    // SAFETY: forwarded from the caller.
    if let Some(answer) = unsafe { normalize_direct(&operands) } {
        return answer;
    }
    let x = required!(operands, 0);
    let gamma = operands.get(1);
    let shift = operands.get(2);
    let residual = operands.get(3);
    let y = required!(operands, 4);
    let kind = operands.word(0);
    let epsilon = operands.real(1);
    let offset = operands.word(2) == 1;
    let groups = usize::try_from(operands.word(3)).unwrap_or(1).max(1);
    if y.rank != x.rank
        || y.extents != x.extents
        || residual.is_some_and(|r| r.extents != x.extents)
    {
        return status::SHAPE;
    }
    let wide = y.wide();
    let width = x.extents[x.rank - 1];
    let group = if kind == norm::GROUP {
        width / groups
    } else {
        width
    };
    if group == 0 || width % group != 0 {
        return status::SHAPE;
    }
    let epsilon = round(epsilon, wide);
    // With a residual the sum `X + residual` is written back into the
    // residual first, and that sum is the value normalised.
    let source = residual.unwrap_or(x);
    rows(&x, |index: &mut [usize; RANK]| {
        let last = x.rank - 1;
        if let Some(residual) = residual {
            for column in 0..width {
                index[last] = column;
                // SAFETY: the caller holds X and the residual for writing.
                unsafe {
                    let held =
                        round(load(&operands, &x, &index[..x.rank]), wide);
                    let added = round(
                        load(&operands, &residual, &index[..x.rank]),
                        wide,
                    );
                    if !encode(
                        &residual,
                        residual.offset(&index[..x.rank]),
                        round(held + added, wide),
                    ) {
                        return status::UNANSWERED;
                    }
                }
            }
        }
        let mut start = 0;
        while start < width {
            let count = round(group as f64, wide);
            let mut sum = 0.0;
            let mut squares = 0.0;
            for column in start..start + group {
                index[last] = column;
                // SAFETY: the caller holds the normalised source.
                let held = round(
                    unsafe { load(&operands, &source, &index[..x.rank]) },
                    wide,
                );
                sum = round(sum + held, wide);
                squares = round(squares + round(held * held, wide), wide);
            }
            let (mean, inverse) = match kind {
                norm::RMS => {
                    let mean = round(squares / count, wide);
                    (
                        0.0,
                        round(
                            1.0 / round(
                                core::f64::math::sqrt(round(
                                    mean + epsilon,
                                    wide,
                                )),
                                wide,
                            ),
                            wide,
                        ),
                    )
                }
                norm::LAYER | norm::GROUP => {
                    let mean = round(sum / count, wide);
                    let mut spread = 0.0;
                    for column in start..start + group {
                        index[last] = column;
                        // SAFETY: as above.
                        let held = round(
                            unsafe {
                                load(&operands, &source, &index[..x.rank])
                            },
                            wide,
                        );
                        let centred = round(held - mean, wide);
                        spread = round(
                            spread + round(centred * centred, wide),
                            wide,
                        );
                    }
                    let variance = round(spread / count, wide);
                    (
                        mean,
                        round(
                            1.0 / round(
                                core::f64::math::sqrt(round(
                                    variance + epsilon,
                                    wide,
                                )),
                                wide,
                            ),
                            wide,
                        ),
                    )
                }
                _ => return status::UNANSWERED,
            };
            for column in start..start + group {
                index[last] = column;
                // SAFETY: as above.
                let held = round(
                    unsafe { load(&operands, &source, &index[..x.rank]) },
                    wide,
                );
                let centred = if kind == norm::RMS {
                    held
                } else {
                    round(held - mean, wide)
                };
                let mut answer = round(centred * inverse, wide);
                if let Some(gamma) = gamma {
                    let mut at = [0_usize; RANK];
                    broadcast(&index[..x.rank], &gamma, &mut at);
                    // SAFETY: the caller holds the gain.
                    let mut scale = round(
                        unsafe { load(&operands, &gamma, &at[..gamma.rank]) },
                        wide,
                    );
                    if offset {
                        scale = round(1.0 + scale, wide);
                    }
                    answer = round(answer * scale, wide);
                }
                if let Some(shift) = shift {
                    let mut at = [0_usize; RANK];
                    broadcast(&index[..x.rank], &shift, &mut at);
                    // SAFETY: the caller holds the shift.
                    answer = round(
                        answer
                            + unsafe {
                                load(&operands, &shift, &at[..shift.rank])
                            },
                        wide,
                    );
                }
                // SAFETY: the caller holds Y for writing.
                if !unsafe { encode(&y, y.offset(&index[..y.rank]), answer) } {
                    return status::UNANSWERED;
                }
            }
            start += group;
        }
        status::DONE
    })
}

/// One logit after its scale and its soft-cap.
fn logit(value: f64, scale: f64, cap: f64, wide: bool) -> f64 {
    let mut value = value;
    if scale != 1.0 {
        value = round(value * round(scale, wide), wide);
    }
    if cap != 0.0 {
        let cap = round(cap, wide);
        value =
            round(cap * round(tanh64(round(value / cap, wide)), wide), wide);
    }
    value
}

/// The reference body of `Softmax`.
unsafe fn softmax_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    // SAFETY: forwarded from the caller.
    if let Some(answer) = unsafe { softmax_direct(&operands) } {
        return answer;
    }
    let x = required!(operands, 0);
    let mask = operands.get(1);
    let sink = operands.get(2);
    let y = required!(operands, 3);
    let scale = if operands.word(0) == 0 {
        1.0
    } else {
        operands.real(0)
    };
    let cap = operands.real(1);
    let log = operands.word(2) == 1;
    if y.rank != x.rank
        || y.extents != x.extents
        || mask.is_some_and(|mask| !fits(&mask, &x))
    {
        return status::SHAPE;
    }
    let wide = y.wide();
    let width = x.extents[x.rank - 1];
    let exp = |value: f64| {
        if wide {
            exp64(value)
        } else {
            f64::from(exp32(value as f32))
        }
    };
    rows(&x, |index: &mut [usize; RANK]| {
        let last = x.rank - 1;
        let value = |index: &[usize]| -> Option<f64> {
            // SAFETY: the caller holds X and the mask.
            unsafe {
                let mut held = logit(
                    round(load(&operands, &x, index), wide),
                    scale,
                    cap,
                    wide,
                );
                if let Some(mask) = mask {
                    let mut at = [0_usize; RANK];
                    broadcast(index, &mask, &mut at);
                    let masked = load(&operands, &mask, &at[..mask.rank]);
                    if mask.code == code::BOOL8 {
                        if masked == 0.0 {
                            return None;
                        }
                    } else {
                        held = round(held + masked, wide);
                    }
                }
                Some(held)
            }
        };
        let sunk = sink.map(|sink| {
            let mut at = [0_usize; RANK];
            broadcast(&index[..last], &sink, &mut at);
            // SAFETY: the caller holds the sink.
            round(unsafe { load(&operands, &sink, &at[..sink.rank]) }, wide)
        });
        let mut maximum = sunk.unwrap_or(f64::NEG_INFINITY);
        for column in 0..width {
            index[last] = column;
            if let Some(held) = value(&index[..x.rank]) {
                if held > maximum || held.is_nan() {
                    maximum = held;
                }
            }
        }
        let mut total = 0.0;
        for column in 0..width {
            index[last] = column;
            if let Some(held) = value(&index[..x.rank]) {
                total = round(total + exp(round(held - maximum, wide)), wide);
            }
        }
        if let Some(sunk) = sunk {
            total = round(total + exp(round(sunk - maximum, wide)), wide);
        }
        let log_total = if log {
            if wide {
                ln64(total)
            } else {
                f64::from(ln(total as f32))
            }
        } else {
            0.0
        };
        for column in 0..width {
            index[last] = column;
            let answer = match value(&index[..x.rank]) {
                Some(held) if log => {
                    round(round(held - maximum, wide) - log_total, wide)
                }
                Some(held) => {
                    round(exp(round(held - maximum, wide)) / total, wide)
                }
                None if log => f64::NEG_INFINITY,
                None => 0.0,
            };
            // SAFETY: the caller holds Y for writing.
            if !unsafe { encode(&y, y.offset(&index[..y.rank]), answer) } {
                return status::UNANSWERED;
            }
        }
        status::DONE
    })
}

/// The reference body of `Reduce`.
unsafe fn reduce_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    // SAFETY: forwarded from the caller.
    if let Some(answer) = unsafe { reduce_direct(&operands) } {
        return answer;
    }
    let x = required!(operands, 0);
    let y = required!(operands, 1);
    let op = operands.word(0);
    let axes = operands.word(1);
    if y.rank != x.rank {
        return status::SHAPE;
    }
    let mut reduced = [1_usize; RANK];
    let mut count = 1_usize;
    for axis in 0..x.rank {
        if axes >> axis & 1 == 1 {
            if y.extents[axis] != 1 {
                return status::SHAPE;
            }
            reduced[axis] = x.extents[axis];
            count *= x.extents[axis];
        } else if y.extents[axis] != x.extents[axis] {
            return status::SHAPE;
        }
    }
    let wide = y.wide() || x.wide();
    if count == 0 {
        // An empty fold answers its identity.
        let identity = match op {
            fold::SUM | fold::SUM_SQUARES | fold::ANY => 0.0,
            fold::PROD | fold::ALL => 1.0,
            fold::LOG_SUM_EXP => f64::NEG_INFINITY,
            _ => f64::NAN,
        };
        // SAFETY: the caller holds Y for writing.
        return every(&y, |index| {
            if unsafe { encode(&y, y.offset(index), identity) } {
                status::DONE
            } else {
                status::UNANSWERED
            }
        });
    }
    every(&y, |index| {
        let mut inner = [0_usize; RANK];
        let mut source = [0_usize; RANK];
        let mut sum = 0.0_f64;
        let mut product = 1.0_f64;
        let mut best: Option<(f64, usize)> = None;
        let mut any = false;
        let mut all = true;
        let mut position = 0_usize;
        let mut maximum = f64::NEG_INFINITY;
        if op == fold::LOG_SUM_EXP {
            loop {
                for axis in 0..x.rank {
                    source[axis] = if axes >> axis & 1 == 1 {
                        inner[axis]
                    } else {
                        index[axis]
                    };
                }
                // SAFETY: the caller holds X.
                let value = round(
                    unsafe { load(&operands, &x, &source[..x.rank]) },
                    wide,
                );
                if value > maximum || value.is_nan() {
                    maximum = value;
                }
                if !advance(&mut inner[..x.rank], &reduced[..x.rank]) {
                    break;
                }
            }
            inner = [0; RANK];
        }
        loop {
            for axis in 0..x.rank {
                source[axis] = if axes >> axis & 1 == 1 {
                    inner[axis]
                } else {
                    index[axis]
                };
            }
            // SAFETY: the caller holds X.
            let value =
                round(unsafe { load(&operands, &x, &source[..x.rank]) }, wide);
            match op {
                fold::SUM | fold::MEAN => sum = round(sum + value, wide),
                fold::SUM_SQUARES => {
                    sum = round(sum + round(value * value, wide), wide)
                }
                fold::PROD => product = round(product * value, wide),
                fold::ANY => any |= value != 0.0,
                fold::ALL => all &= value != 0.0,
                fold::MAX | fold::ARG_MAX => {
                    if best.is_none_or(|(held, _)| {
                        value > held || (value.is_nan() && !held.is_nan())
                    }) {
                        best = Some((value, position));
                    }
                }
                fold::MIN | fold::ARG_MIN => {
                    if best.is_none_or(|(held, _)| {
                        value < held || (value.is_nan() && !held.is_nan())
                    }) {
                        best = Some((value, position));
                    }
                }
                fold::LOG_SUM_EXP => {
                    let exp = if wide {
                        exp64(round(value - maximum, wide))
                    } else {
                        f64::from(exp32((value - maximum) as f32))
                    };
                    sum = round(sum + exp, wide);
                }
                _ => return status::UNANSWERED,
            }
            position += 1;
            if !advance(&mut inner[..x.rank], &reduced[..x.rank]) {
                break;
            }
        }
        let answer = match op {
            fold::SUM | fold::SUM_SQUARES => sum,
            fold::MEAN => round(sum / round(count as f64, wide), wide),
            fold::PROD => product,
            fold::ANY => f64::from(u8::from(any)),
            fold::ALL => f64::from(u8::from(all)),
            fold::MAX | fold::MIN => best.map_or(f64::NAN, |(value, _)| value),
            fold::ARG_MAX | fold::ARG_MIN => {
                let at = best.map_or(0, |(_, at)| at);
                // SAFETY: the caller holds Y for writing.
                unsafe { encode_integer(&y, y.offset(index), at as i64) };
                return status::DONE;
            }
            fold::LOG_SUM_EXP => {
                let log = if wide {
                    ln64(sum)
                } else {
                    f64::from(ln(sum as f32))
                };
                round(maximum + log, wide)
            }
            _ => return status::UNANSWERED,
        };
        // SAFETY: the caller holds Y for writing.
        if unsafe { encode(&y, y.offset(index), answer) } {
            status::DONE
        } else {
            status::UNANSWERED
        }
    })
}

/// The reference body of `TopK`.
unsafe fn top_k_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    // SAFETY: forwarded from the caller.
    if let Some(answer) = unsafe { top_k_direct(&operands) } {
        return answer;
    }
    let x = required!(operands, 0);
    let values = operands.get(1);
    let indices = operands.get(2);
    let k = usize::try_from(operands.word(0)).unwrap_or(0);
    let largest = operands.word(1) != 0;
    let width = x.extents[x.rank.max(1) - 1];
    if k > width || values.is_none() && indices.is_none() {
        return status::SHAPE;
    }
    // The order: NaN ranks first among the largest, and ties keep the lower
    // index first.
    let before = |a: f64, b: f64| -> bool {
        if largest {
            (a.is_nan() && !b.is_nan()) || a > b
        } else {
            (b.is_nan() && !a.is_nan()) || a < b
        }
    };
    rows(&x, |index: &mut [usize; RANK]| {
        let last = x.rank - 1;
        let mut taken_until: Option<(f64, usize)> = None;
        for rank in 0..k {
            let mut best: Option<(f64, usize)> = None;
            for column in 0..width {
                index[last] = column;
                // SAFETY: the caller holds X.
                let value = unsafe { load(&operands, &x, &index[..x.rank]) };
                let after_taken = match taken_until {
                    None => true,
                    Some((held, at)) => {
                        before(held, value)
                            || (!before(value, held) && column > at)
                    }
                };
                if after_taken
                    && best.is_none_or(|(held, _)| before(value, held))
                {
                    best = Some((value, column));
                }
            }
            let Some((value, column)) = best else {
                return status::SHAPE;
            };
            taken_until = Some((value, column));
            index[last] = rank;
            // SAFETY: the caller holds the outputs for writing.
            unsafe {
                if let Some(values) = values {
                    if !encode(
                        &values,
                        values.offset(&index[..values.rank]),
                        value,
                    ) {
                        return status::UNANSWERED;
                    }
                }
                if let Some(indices) = indices {
                    encode_integer(
                        &indices,
                        indices.offset(&index[..indices.rank]),
                        column as i64,
                    );
                }
            }
        }
        status::DONE
    })
}

/// The reference body of `Scan`.
unsafe fn scan_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let x = required!(operands, 0);
    let a = operands.get(1);
    let c = operands.get(3);
    let state = operands.get(4);
    let y = required!(operands, 5);
    let op = operands.word(0);
    let Ok(axis) = usize::try_from(operands.word(1)) else {
        return status::MALFORMED;
    };
    let reverse = operands.word(2) == 1;
    if axis >= x.rank || y.extents != x.extents {
        return status::SHAPE;
    }
    let wide = y.wide();
    let length = x.extents[axis];
    let mut outer_extents = x.extents;
    outer_extents[axis] = 1;
    let mut index = [0_usize; RANK];
    loop {
        let mut held = match op {
            running::PROD => 1.0,
            running::MAX => f64::NEG_INFINITY,
            running::MIN => f64::INFINITY,
            _ => 0.0,
        };
        if op == running::RECURRENCE {
            if let Some(state) = state {
                let mut at = [0_usize; RANK];
                broadcast(&index[..x.rank], &state, &mut at);
                // SAFETY: the caller holds the state.
                held = round(
                    unsafe { load(&operands, &state, &at[..state.rank]) },
                    wide,
                );
            }
        }
        for step in 0..length {
            index[axis] = if reverse { length - 1 - step } else { step };
            // SAFETY: the caller holds X.
            let value =
                round(unsafe { load(&operands, &x, &index[..x.rank]) }, wide);
            held = match op {
                running::SUM => round(held + value, wide),
                running::PROD => round(held * value, wide),
                running::MAX => {
                    if value > held || value.is_nan() {
                        value
                    } else {
                        held
                    }
                }
                running::MIN => {
                    if value < held || value.is_nan() {
                        value
                    } else {
                        held
                    }
                }
                running::RECURRENCE => {
                    let decay = match a {
                        Some(a) => {
                            let mut at = [0_usize; RANK];
                            broadcast(&index[..x.rank], &a, &mut at);
                            // SAFETY: the caller holds A.
                            round(
                                unsafe { load(&operands, &a, &at[..a.rank]) },
                                wide,
                            )
                        }
                        None => 1.0,
                    };
                    round(round(decay * held, wide) + value, wide)
                }
                _ => return status::UNANSWERED,
            };
            let answer = match (op, c) {
                (running::RECURRENCE, Some(c)) => {
                    let mut at = [0_usize; RANK];
                    broadcast(&index[..x.rank], &c, &mut at);
                    // SAFETY: the caller holds C.
                    round(
                        unsafe { load(&operands, &c, &at[..c.rank]) } * held,
                        wide,
                    )
                }
                _ => held,
            };
            // SAFETY: the caller holds Y for writing.
            if !unsafe { encode(&y, y.offset(&index[..y.rank]), answer) } {
                return status::UNANSWERED;
            }
        }
        if op == running::RECURRENCE {
            if let Some(state) = state {
                index[axis] = 0;
                let mut at = [0_usize; RANK];
                broadcast(&index[..x.rank], &state, &mut at);
                // SAFETY: the caller holds the state for writing.
                if !unsafe {
                    encode(&state, state.offset(&at[..state.rank]), held)
                } {
                    crate::tracing::warn!(
                        "failed to encode an element of code {}",
                        state.code
                    );
                }
            }
        }
        index[axis] = 0;
        if !advance(&mut index[..x.rank], &outer_extents[..x.rank]) {
            return status::DONE;
        }
    }
}

/// The reference body of `Rotate`.
unsafe fn rotate_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    // SAFETY: forwarded from the caller.
    if let Some(answer) = unsafe { rotate_direct(&operands) } {
        return answer;
    }
    let x = required!(operands, 0);
    let cos = required!(operands, 1);
    let sin = required!(operands, 2);
    let y = required!(operands, 3);
    let layout = operands.word(0);
    let width = x.extents[x.rank.max(1) - 1];
    let rotary = match operands.word(1) {
        0 => width,
        held => usize::try_from(held).unwrap_or(width).min(width),
    };
    if y.extents != x.extents || rotary % 2 != 0 {
        return status::SHAPE;
    }
    let wide = y.wide();
    let half = rotary / 2;
    rows(&x, |index: &mut [usize; RANK]| {
        let last = x.rank - 1;
        for pair in 0..half {
            let (left, right) = match layout {
                pairs::SPLIT_HALF => (pair, pair + half),
                pairs::INTERLEAVED => (2 * pair, 2 * pair + 1),
                _ => return status::UNANSWERED,
            };
            index[last] = pair;
            let mut at = [0_usize; RANK];
            broadcast(&index[..x.rank], &cos, &mut at);
            // SAFETY: the caller holds the tables.
            let c =
                round(unsafe { load(&operands, &cos, &at[..cos.rank]) }, wide);
            broadcast(&index[..x.rank], &sin, &mut at);
            // SAFETY: as above.
            let s =
                round(unsafe { load(&operands, &sin, &at[..sin.rank]) }, wide);
            index[last] = left;
            // SAFETY: the caller holds X.
            let l =
                round(unsafe { load(&operands, &x, &index[..x.rank]) }, wide);
            let out_left = y.offset(&index[..y.rank]);
            index[last] = right;
            // SAFETY: as above.
            let r =
                round(unsafe { load(&operands, &x, &index[..x.rank]) }, wide);
            let out_right = y.offset(&index[..y.rank]);
            let first = round(round(l * c, wide) - round(r * s, wide), wide);
            let second = round(round(r * c, wide) + round(l * s, wide), wide);
            // SAFETY: the caller holds Y for writing.
            unsafe {
                if !encode(&y, out_left, first)
                    || !encode(&y, out_right, second)
                {
                    return status::UNANSWERED;
                }
            }
        }
        for column in rotary..width {
            index[last] = column;
            // SAFETY: the caller holds X and Y.
            unsafe {
                let held = load(&operands, &x, &index[..x.rank]);
                if !encode(&y, y.offset(&index[..y.rank]), held) {
                    return status::UNANSWERED;
                }
            }
        }
        status::DONE
    })
}

/// The table index one gathered or scattered element reaches, or the policy's
/// answer for an index outside the table.
enum Reached {
    At([usize; RANK]),
    Zero,
    Fault,
}

/// Maps one index of the indexed operand to the table index it reaches.
///
/// The take form reads `index` at the middle axes of `position`: the
/// table's axes before `axis`, then the index operand's axes, then the
/// table's axes after `axis`. The elementwise form reads `index` at the
/// whole position and replaces axis `axis` with it.
unsafe fn reach(
    table: &View,
    index: &View,
    position: &[usize],
    axis: usize,
    form: u64,
    policy: u64,
) -> Reached {
    let mut target = [0_usize; RANK];
    let mut at = [0_usize; RANK];
    let held = if form == indexing::ELEMENTWISE {
        at[..index.rank].copy_from_slice(&position[..index.rank]);
        target[..table.rank].copy_from_slice(&position[..table.rank]);
        // SAFETY: the caller holds the index operand.
        unsafe {
            decode_integer(
                index.code,
                index.base,
                index.offset(&at[..index.rank]),
            )
        }
    } else {
        at[..index.rank].copy_from_slice(&position[axis..axis + index.rank]);
        target[..axis].copy_from_slice(&position[..axis]);
        target[axis + 1..table.rank].copy_from_slice(
            &position
                [axis + index.rank..axis + index.rank + table.rank - axis - 1],
        );
        // SAFETY: the caller holds the index operand.
        unsafe {
            decode_integer(
                index.code,
                index.base,
                index.offset(&at[..index.rank]),
            )
        }
    };
    let extent = table.extents[axis] as i64;
    let held = if held < 0 { held + extent } else { held };
    target[axis] = if (0..extent).contains(&held) {
        held as usize
    } else {
        match policy {
            outside::ZERO => return Reached::Zero,
            outside::CLAMP => held.clamp(0, extent - 1) as usize,
            _ => return Reached::Fault,
        }
    };
    Reached::At(target)
}

/// The reference body of `Gather`.
unsafe fn gather_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    // SAFETY: forwarded from the caller.
    if let Some(answer) = unsafe { gather_direct(&operands) } {
        return answer;
    }
    let table = required!(operands, 0);
    let index = required!(operands, 1);
    let y = required!(operands, 2);
    let Ok(axis) = usize::try_from(operands.word(0)) else {
        return status::MALFORMED;
    };
    let policy = operands.word(1);
    let form = operands.word(2);
    let expected = if form == indexing::ELEMENTWISE {
        index.rank
    } else {
        table.rank + index.rank - 1
    };
    if axis >= table.rank || y.rank != expected {
        return status::SHAPE;
    }
    let integral = table.integral() && y.integral();
    let plain = table.code == y.code && table.bare();
    every(&y, |position| {
        // SAFETY: the caller holds the table, the index operand and Y.
        unsafe {
            let out = y.offset(position);
            match reach(&table, &index, position, axis, form, policy) {
                Reached::At(target) => {
                    let from = table.offset(&target[..table.rank]);
                    if plain
                        && table.code != code::E2M1
                        && table.code != code::I4
                        && table.code != code::U4
                        && table.code != code::Q4_0
                        && table.code != code::Q8_0
                    {
                        let (_, size) = element(table.code);
                        ::core::ptr::copy_nonoverlapping(
                            table.base.offset(from * size as isize),
                            y.base.offset(out * size as isize),
                            size,
                        );
                    } else if integral {
                        encode_integer(
                            &y,
                            out,
                            decode_integer(table.code, table.base, from),
                        );
                    } else if !encode(
                        &y,
                        out,
                        load(&operands, &table, &target[..table.rank]),
                    ) {
                        return status::UNANSWERED;
                    }
                }
                Reached::Zero => {
                    if !encode(&y, out, 0.0) {
                        crate::tracing::warn!(
                            "failed to encode an element of code {}",
                            y.code
                        );
                    }
                }
                Reached::Fault => return status::INDEX,
            }
        }
        status::DONE
    })
}

/// The bytes one element of a byte-aligned encoding spans.
const fn element(code: u64) -> (u64, usize) {
    match code {
        code::F64 | code::I64 => (code, 8),
        code::F32 | code::I32 => (code, 4),
        code::BF16 | code::F16 | code::I16 => (code, 2),
        _ => (code, 1),
    }
}

/// The reference body of `Scatter`.
unsafe fn scatter_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let table = required!(operands, 0);
    let index = required!(operands, 1);
    let source = required!(operands, 2);
    let Ok(axis) = usize::try_from(operands.word(0)) else {
        return status::MALFORMED;
    };
    let mode = operands.word(1);
    let form = operands.word(2);
    let expected = if form == indexing::ELEMENTWISE {
        index.rank
    } else {
        table.rank + index.rank - 1
    };
    if axis >= table.rank || source.rank != expected {
        return status::SHAPE;
    }
    let wide = table.wide();
    let plain = table.code == source.code
        && source.bare()
        && mode == combine::ASSIGN
        && !matches!(
            table.code,
            code::E2M1 | code::I4 | code::U4 | code::Q4_0 | code::Q8_0
        );
    every(&source, |position| {
        // SAFETY: the caller holds the table, the index operand and the source.
        unsafe {
            match reach(&table, &index, position, axis, form, outside::FAULT) {
                Reached::At(target) => {
                    let into = table.offset(&target[..table.rank]);
                    if plain {
                        let (_, size) = element(table.code);
                        ::core::ptr::copy(
                            source.base.offset(
                                source.offset(position) * size as isize,
                            ),
                            table.base.offset(into * size as isize),
                            size,
                        );
                        return status::DONE;
                    }
                    let value = round(load(&operands, &source, position), wide);
                    let answer = match mode {
                        combine::ASSIGN => value,
                        combine::ADD => round(
                            load(&operands, &table, &target[..table.rank])
                                + value,
                            wide,
                        ),
                        combine::MAX => {
                            load(&operands, &table, &target[..table.rank])
                                .max(value)
                        }
                        _ => return status::UNANSWERED,
                    };
                    if !encode(&table, into, answer) {
                        return status::UNANSWERED;
                    }
                    status::DONE
                }
                Reached::Zero | Reached::Fault => status::INDEX,
            }
        }
    })
}

/// The reference body of `Convert`.
unsafe fn convert_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let x = required!(operands, 0);
    let y = required!(operands, 1);
    if !fits(&x, &y) {
        return status::SHAPE;
    }
    let integral = x.integral() && y.integral();
    let plain = x.code == y.code
        && x.bare()
        && !matches!(
            x.code,
            code::E2M1 | code::I4 | code::U4 | code::Q4_0 | code::Q8_0
        );
    every(&y, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, &x, &mut at);
        let out = y.offset(index);
        // SAFETY: the caller holds X and Y.
        unsafe {
            if plain {
                let (_, size) = element(x.code);
                ::core::ptr::copy(
                    x.base.offset(x.offset(&at[..x.rank]) * size as isize),
                    y.base.offset(out * size as isize),
                    size,
                );
            } else if integral {
                encode_integer(
                    &y,
                    out,
                    decode_integer(x.code, x.base, x.offset(&at[..x.rank])),
                );
            } else if !encode(&y, out, load(&operands, &x, &at[..x.rank])) {
                return status::UNANSWERED;
            }
        }
        status::DONE
    })
}

/// The reference body of `Fill`.
unsafe fn fill_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let y = required!(operands, 0);
    let form = operands.word(0);
    let (start, step) = (operands.real(1), operands.real(2));
    let mut position = 0_u64;
    every(&y, |index| {
        let value = match form {
            form::CONSTANT => start,
            form::SEQUENCE => start + position as f64 * step,
            _ => return status::UNANSWERED,
        };
        position += 1;
        // SAFETY: the caller holds Y for writing.
        unsafe {
            if y.integral() {
                encode_integer(&y, y.offset(index), value as i64);
                status::DONE
            } else if encode(&y, y.offset(index), value) {
                status::DONE
            } else {
                status::UNANSWERED
            }
        }
    })
}

// ---------------------------------------------------------------------------
// MapTernary, Quantize, Compact.
// ---------------------------------------------------------------------------

/// The exact product of two binary64 values as a rounded product and its
/// error (Veltkamp's split, Dekker's product).
#[inline(always)]
fn exact_product(a: f64, b: f64) -> (f64, f64) {
    let split = |x: f64| {
        let held = 134_217_729.0 * x;
        let high = held - (held - x);
        (high, x - high)
    };
    let product = a * b;
    let (a_high, a_low) = split(a);
    let (b_high, b_low) = split(b);
    (
        product,
        ((a_high * b_high - product) + a_high * b_low + a_low * b_high)
            + a_low * b_low,
    )
}

/// `a·b + c` rounded once into the precision a row computes in.
///
/// Binary32 operands: the product is exact in binary64, the sum rounds to
/// odd in binary64 and then to nearest binary32, which is the correctly
/// rounded fused result. Binary64 operands: the exact product split into a
/// rounded product and its error, the sum's own error added back once.
#[inline(always)]
fn fused(a: f64, b: f64, c: f64, wide: bool) -> f64 {
    if wide {
        let (product, error) = exact_product(a, b);
        let sum = product + c;
        if !sum.is_finite() {
            return sum;
        }
        let back = sum - product;
        let lost = (product - (sum - back)) + (c - back);
        return sum + (lost + error);
    }
    let product = a * b;
    let sum = product + c;
    let back = sum - product;
    let lost = (product - (sum - back)) + (c - back);
    if lost == 0.0 || !sum.is_finite() {
        return f64::from(sum as f32);
    }
    let bits = sum.to_bits();
    let odd = if bits & 1 == 1 {
        sum
    } else if (lost > 0.0) == (sum > 0.0) {
        f64::from_bits(bits + 1)
    } else {
        f64::from_bits(bits - 1)
    };
    f64::from(odd as f32)
}

/// Applies one `MapTernary` operation at a row's precision.
fn ternary_value(
    op: u64,
    a: f64,
    b: f64,
    c: f64,
    value: f64,
    wide: bool,
) -> Option<f64> {
    let r = |x: f64| round(x, wide);
    Some(match op {
        ternary::FMA => fused(a, b, c, wide),
        ternary::MUL_ADD => {
            let scaled = if value == 1.0 { a } else { r(value * a) };
            r(c + r(scaled * b))
        }
        ternary::MUL_DIV => {
            let scaled = if value == 1.0 { a } else { r(value * a) };
            r(c + r(scaled / b))
        }
        ternary::LERP => {
            let span = r(b - a);
            if c.abs() < 0.5 {
                r(a + r(c * span))
            } else {
                r(b - r(span * r(1.0 - c)))
            }
        }
        ternary::CLAMP => {
            // `min(max(a, b), c)` in the order of `std::max` and `std::min`.
            if a.is_nan() || b.is_nan() || c.is_nan() {
                f64::NAN
            } else {
                let low = if a < b { b } else { a };
                if c < low { c } else { low }
            }
        }
        _ => return None,
    })
}

/// Applies one `MapTernary` operation to one triple at a row's precision:
/// the meaning every lane answers the row with, one triple at a time.
#[must_use]
pub fn ternary_scalar(
    op: u64,
    a: f64,
    b: f64,
    c: f64,
    value: f64,
    wide: bool,
) -> Option<f64> {
    ternary_value(op, a, b, c, value, wide)
}

/// The reference body of `MapTernary`.
unsafe fn map_ternary_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let a = required!(operands, 0);
    let b = required!(operands, 1);
    let c = required!(operands, 2);
    let y = required!(operands, 3);
    let op = operands.word(0);
    let value = if operands.word(1) == 0 {
        1.0
    } else {
        operands.real(1)
    };
    if !fits(&a, &y) || !fits(&b, &y) || !fits(&c, &y) {
        return status::SHAPE;
    }
    let wide = y.wide() || a.wide() || b.wide() || c.wide();
    let value = round(value, wide);
    every(&y, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, &a, &mut at);
        // SAFETY: the caller holds A, B and C.
        let first = round(unsafe { load(&operands, &a, &at[..a.rank]) }, wide);
        broadcast(index, &b, &mut at);
        // SAFETY: as above.
        let second = round(unsafe { load(&operands, &b, &at[..b.rank]) }, wide);
        broadcast(index, &c, &mut at);
        // SAFETY: as above.
        let third = round(unsafe { load(&operands, &c, &at[..c.rank]) }, wide);
        let Some(answer) = ternary_value(op, first, second, third, value, wide)
        else {
            return status::UNANSWERED;
        };
        // SAFETY: the caller holds Y for writing.
        if unsafe { encode(&y, y.offset(index), answer) } {
            status::DONE
        } else {
            status::UNANSWERED
        }
    })
}

/// The largest and the smallest value an encoding holds: the saturation
/// bounds of a quantised write.
#[must_use]
pub const fn bounds(code: u64) -> (f64, f64) {
    match code {
        code::F8E4M3 => (448.0, -448.0),
        code::F8E5M2 => (57344.0, -57344.0),
        code::E2M1 => (6.0, -6.0),
        code::I8 => (127.0, -128.0),
        code::U8 | code::BOOL8 => (255.0, 0.0),
        code::I4 => (7.0, -8.0),
        code::U4 => (15.0, 0.0),
        code::I16 => (32767.0, -32768.0),
        code::I32 => (2_147_483_647.0, -2_147_483_648.0),
        code::I64 => (9.223_372_036_854_776e18, -9.223_372_036_854_776e18),
        code::F16 => (65504.0, -65504.0),
        code::BF16 => (3.389_531_389_251_535_5e38, -3.389_531_389_251_535_5e38),
        code::F32 => (f32::MAX as f64, -(f32::MAX as f64)),
        _ => (f64::MAX, -f64::MAX),
    }
}

/// Steps a row-major index over the box `[low, high)`, answering `false`
/// past its end.
#[inline(always)]
fn advance_within(index: &mut [usize], low: &[usize], high: &[usize]) -> bool {
    for axis in (0..index.len()).rev() {
        index[axis] += 1;
        if index[axis] < high[axis] {
            return true;
        }
        index[axis] = low[axis];
    }
    false
}

/// `⌊log2 value⌋` of one positive finite binary64 value.
#[inline(always)]
fn exponent_of(value: f64) -> i64 {
    let bits = value.to_bits();
    let field = ((bits >> 52) & 0x7ff) as i64;
    if field == 0 {
        // A subnormal: the position of its leading bit.
        let mantissa = bits & ((1 << 52) - 1);
        -1074 + 63 - i64::from(mantissa.leading_zeros())
    } else {
        field - 1023
    }
}

/// The scale and the zero point of one block of `Quantize` from its
/// statistics `[max|x|, min(0, x), max(0, x)]` and the bounds
/// `[qmin, qmax, floor]`, at a row's precision: the one rule every lane
/// answers a computed block with.
#[must_use]
pub fn block_scale(
    form: u64,
    statistics: [f64; 3],
    bounds: [f64; 3],
    wide: bool,
) -> (f64, f64) {
    let [largest, minimum, maximum] = statistics;
    let [qmin, qmax, floor] = bounds;
    let floored = |scale: f64| {
        if floor > 0.0 && scale < floor {
            floor
        } else {
            scale
        }
    };
    match form {
        scaling::ABSMAX => {
            (floored(round(largest / round(qmax, wide), wide)), 0.0)
        }
        scaling::RANGE => {
            let scale = floored(round(
                round(maximum - minimum, wide) / round(qmax - qmin, wide),
                wide,
            ));
            let zero = if scale == 0.0 {
                qmin
            } else {
                let shifted = round(qmin - round(minimum / scale, wide), wide);
                core::f64::math::round_ties_even(shifted.clamp(qmin, qmax))
            };
            (scale, zero)
        }
        _ => {
            let exponent = if largest == 0.0 {
                -127
            } else {
                (exponent_of(largest) - exponent_of(qmax)).clamp(-127, 127)
            };
            (
                floored(f64::from_bits(((exponent + 1023) as u64) << 52)),
                0.0,
            )
        }
    }
}

/// One quantised value from `x / scale` and the zero point, before its
/// write: whole and saturated for an integer encoding (ties to even, or
/// toward zero), saturated for a float encoding, which rounds it once as it
/// encodes it.
#[must_use]
pub fn quantized(
    ratio: f64,
    zero: f64,
    bounds: [f64; 2],
    integer: bool,
    toward_zero: bool,
    wide: bool,
) -> f64 {
    let [qmin, qmax] = bounds;
    if integer {
        let whole = if toward_zero {
            core::f64::math::trunc(ratio)
        } else {
            core::f64::math::round_ties_even(ratio)
        };
        let whole = if whole.is_nan() { zero } else { whole + zero };
        whole.clamp(qmin, qmax)
    } else {
        let shifted = round(ratio + zero, wide);
        if shifted.is_nan() {
            shifted
        } else {
            shifted.clamp(qmin, qmax)
        }
    }
}

/// The reference body of `Quantize`.
///
/// Operands: X (slot 0), Q (slot 1, written), S (slot 2: the block scales,
/// read where the descriptor states them and written where the row computes
/// them), Z (slot 3: the block zero points, the same way, absent for a
/// symmetric encoding); slot 4 holds a block scale X itself names.
/// Attributes: the scaling (word 0), `qmax` (word 1), the least scale
/// (word 2), `qmin` (word 3); a zero word takes the encoding's own bound,
/// and `−0.0` states zero.
///
/// A computed block scale is encoded into S first and read back, so Q and the
/// stored S always dequantise together; Q is `saturate(round(x / s) + z)`
/// for an integer encoding and `saturate(x / s + z)` rounded once for a
/// float encoding.
unsafe fn quantize_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let x = required!(operands, 0);
    let q = required!(operands, 1);
    let s = required!(operands, 2);
    let z = operands.get(3);
    let form = operands.word(0);
    let (top, bottom) = bounds(q.code);
    let qmax = if operands.word(1) == 0 {
        top
    } else {
        operands.real(1)
    };
    let floor = operands.real(2);
    let qmin = if operands.word(3) == 0 {
        bottom
    } else {
        operands.real(3)
    };
    if q.rank != x.rank
        || q.extents[..q.rank] != x.extents[..x.rank]
        || s.rank > x.rank
        || z.is_some_and(|z| {
            z.rank != s.rank || z.extents[..z.rank] != s.extents[..s.rank]
        })
    {
        return status::SHAPE;
    }
    if !matches!(form, scaling::ABSMAX | scaling::RANGE | scaling::EXPONENT) {
        return status::UNANSWERED;
    }
    let wide = x.wide() || q.wide() || s.wide();
    let computes = s.role & role::WRITE != 0;
    if computes {
        let answer = every(&s, |block| {
            let mut low = [0_usize; RANK];
            let mut high = [1_usize; RANK];
            for axis in 0..x.rank {
                if axis < s.rank {
                    let size =
                        x.extents[axis].div_ceil(s.extents[axis].max(1)).max(1);
                    low[axis] = block[axis] * size;
                    high[axis] = (low[axis] + size).min(x.extents[axis]);
                } else {
                    high[axis] = x.extents[axis];
                }
            }
            let mut largest = 0.0_f64;
            let mut minimum = 0.0_f64;
            let mut maximum = 0.0_f64;
            let mut index = low;
            if (0..x.rank).all(|axis| low[axis] < high[axis]) {
                loop {
                    // SAFETY: the caller holds X.
                    let value = round(
                        unsafe { load(&operands, &x, &index[..x.rank]) },
                        wide,
                    );
                    if !value.is_nan() {
                        largest = largest.max(value.abs());
                        minimum = minimum.min(value);
                        maximum = maximum.max(value);
                    }
                    if !advance_within(
                        &mut index[..x.rank],
                        &low[..x.rank],
                        &high[..x.rank],
                    ) {
                        break;
                    }
                }
            }
            let (scale, zero) = block_scale(
                form,
                [largest, minimum, maximum],
                [qmin, qmax, floor],
                wide,
            );
            let mut at = [0_usize; RANK];
            at[..s.rank].copy_from_slice(&block[..s.rank]);
            let own = match s.scale {
                // SAFETY: the caller holds S's own scale.
                Some(slot) => unsafe {
                    scale_of(&operands, &s, slot, &at[..s.rank], 4)
                },
                None => 1.0,
            };
            let stored = if own == 1.0 {
                scale
            } else {
                round(scale / own, wide)
            };
            // SAFETY: the caller holds S and Z for writing.
            unsafe {
                if !encode(&s, s.offset(&at[..s.rank]), stored) {
                    return status::UNANSWERED;
                }
                if let Some(z) = z {
                    if z.integral() {
                        encode_integer(
                            &z,
                            z.offset(&at[..z.rank]),
                            zero as i64,
                        );
                    } else if !encode(&z, z.offset(&at[..z.rank]), zero) {
                        return status::UNANSWERED;
                    }
                }
            }
            status::DONE
        });
        if answer != status::DONE {
            return answer;
        }
    }
    let integral = q.integral();
    every(&q, |index| {
        let at = blocked(&x, &s, index);
        // SAFETY: the caller holds X, S and Z, and Q for writing.
        unsafe {
            let value = round(load(&operands, &x, index), wide);
            let scale = round(load(&operands, &s, &at[..s.rank]), wide);
            let zero = match z {
                Some(z) => decode(z.code, z.base, z.offset(&at[..z.rank])),
                None => 0.0,
            };
            let ratio = if scale == 0.0 || scale.is_nan() {
                0.0
            } else {
                round(value / scale, wide)
            };
            let out = q.offset(index);
            let held = quantized(
                ratio,
                zero,
                [qmin, qmax],
                integral,
                q.toward_zero,
                wide,
            );
            if integral {
                encode_integer(&q, out, held as i64);
                status::DONE
            } else if encode(&q, out, held) {
                status::DONE
            } else {
                status::UNANSWERED
            }
        }
    })
}

/// The reference body of `Compact`.
///
/// Operands: X (slot 0, the values; absent for the coordinate and position
/// forms), M (slot 1, the mask: an element is selected where it reads
/// nonzero), Y (slot 2, written from its first element in row-major order of
/// the walk, up to its outermost extent), N (slot 3, written: how many
/// elements the mask selects, every one counted). The walk spans X's extents
/// where M broadcasts onto X, and M's extents otherwise.
unsafe fn compact_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    let x = operands.get(0);
    let m = required!(operands, 1);
    let y = required!(operands, 2);
    let n = operands.get(3);
    let form = operands.word(0);
    let walk = match (form, x) {
        (selecting::VALUES, Some(x)) if fits(&m, &x) => x,
        (selecting::VALUES, Some(x)) if fits(&x, &m) => m,
        (selecting::VALUES, _) => return status::SHAPE,
        _ => m,
    };
    let capacity = if y.rank == 0 { 1 } else { y.extents[0] };
    match form {
        selecting::VALUES | selecting::POSITIONS if y.rank != 1 => {
            return status::SHAPE;
        }
        selecting::COORDINATES if y.rank != 2 || y.extents[1] != walk.rank => {
            return status::SHAPE;
        }
        selecting::VALUES | selecting::POSITIONS | selecting::COORDINATES => {}
        _ => return status::UNANSWERED,
    }
    let copies = x.is_some_and(|x| {
        x.code == y.code
            && x.bare()
            && !matches!(
                x.code,
                code::E2M1 | code::I4 | code::U4 | code::Q4_0 | code::Q8_0
            )
    });
    let integral = x.is_some_and(|x| x.integral()) && y.integral();
    let mut count = 0_usize;
    let mut position = 0_i64;
    let answer = every(&walk, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, &m, &mut at);
        // SAFETY: the caller holds M.
        let chosen =
            unsafe { decode(m.code, m.base, m.offset(&at[..m.rank])) } != 0.0;
        let here = position;
        position += 1;
        if !chosen {
            return status::DONE;
        }
        let slot = count;
        count += 1;
        if slot >= capacity {
            return status::DONE;
        }
        // SAFETY: the caller holds X, and Y for writing.
        unsafe {
            match form {
                selecting::VALUES => {
                    let Some(x) = x else { return status::MALFORMED };
                    broadcast(index, &x, &mut at);
                    let out = y.offset(&[slot]);
                    if copies {
                        let (_, size) = element(x.code);
                        ::core::ptr::copy(
                            x.base.offset(
                                x.offset(&at[..x.rank]) * size as isize,
                            ),
                            y.base.offset(out * size as isize),
                            size,
                        );
                    } else if integral {
                        encode_integer(
                            &y,
                            out,
                            decode_integer(
                                x.code,
                                x.base,
                                x.offset(&at[..x.rank]),
                            ),
                        );
                    } else if !encode(
                        &y,
                        out,
                        load(&operands, &x, &at[..x.rank]),
                    ) {
                        return status::UNANSWERED;
                    }
                }
                selecting::POSITIONS => {
                    encode_integer(&y, y.offset(&[slot]), here)
                }
                _ => {
                    for (axis, coordinate) in index.iter().enumerate() {
                        encode_integer(
                            &y,
                            y.offset(&[slot, axis]),
                            *coordinate as i64,
                        );
                    }
                }
            }
        }
        status::DONE
    });
    if answer != status::DONE {
        return answer;
    }
    if let Some(n) = n {
        // SAFETY: the caller holds N for writing.
        unsafe {
            encode_integer(&n, n.offset(&[0; RANK][..n.rank]), count as i64)
        };
    }
    status::DONE
}

/// How many value columns one pass of `Attend` accumulates.
const COLUMNS: usize = 256;

/// The reference body of `Attend`.
unsafe fn attend_body(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let operands = operands!(words, bases);
    // SAFETY: forwarded from the caller.
    if let Some(answer) = unsafe { attend_direct(&operands) } {
        return answer;
    }
    let q = required!(operands, 0);
    let k = required!(operands, 1);
    let v = required!(operands, 2);
    let y = required!(operands, 3);
    let mask = operands.get(4);
    let sinks = operands.get(5);
    let positions = operands.get(6);
    let lengths = operands.get(7);
    let scale = if operands.word(0) == 0 {
        1.0
    } else {
        operands.real(0)
    };
    let cap = operands.real(1);
    let window = usize::try_from(operands.word(2)).unwrap_or(0);
    let causal = operands.word(3) == 1;
    if q.rank != 4 || k.rank != 4 || v.rank != 4 || y.rank != 4 {
        return status::SHAPE;
    }
    let [batch, queries, heads, depth] =
        [q.extents[0], q.extents[1], q.extents[2], q.extents[3]];
    let [keys, kv_heads, value_depth] =
        [k.extents[1], k.extents[2], v.extents[3]];
    if kv_heads == 0
        || heads % kv_heads != 0
        || k.extents[3] != depth
        || v.extents[1] != keys
        || v.extents[2] != kv_heads
        || y.extents[..4] != [batch, queries, heads, value_depth]
    {
        return status::SHAPE;
    }
    let group = heads / kv_heads;
    let wide = y.wide();
    let exp = |value: f64| {
        if wide {
            exp64(value)
        } else {
            f64::from(exp32(value as f32))
        }
    };
    for image in 0..batch {
        // SAFETY: the caller holds the lengths.
        let valid = lengths.map_or(keys, |lengths| unsafe {
            usize::try_from(decode_integer(
                lengths.code,
                lengths.base,
                lengths.offset(&[image]),
            ))
            .unwrap_or(0)
            .min(keys)
        });
        for query in 0..queries {
            // SAFETY: the caller holds the positions.
            let at = positions.map_or(
                (valid + query).saturating_sub(queries),
                |positions| unsafe {
                    usize::try_from(decode_integer(
                        positions.code,
                        positions.base,
                        positions.offset(&[image, query]),
                    ))
                    .unwrap_or(0)
                },
            );
            for head in 0..heads {
                let kv = head / group;
                let score = |slot: usize| -> Option<f64> {
                    if causal && slot > at || window != 0 && slot + window <= at
                    {
                        return None;
                    }
                    let mut sum = 0.0_f64;
                    for lane in 0..depth {
                        // SAFETY: the caller holds Q and K.
                        let (left, right) = unsafe {
                            (
                                load(
                                    &operands,
                                    &q,
                                    &[image, query, head, lane],
                                ),
                                load(&operands, &k, &[image, slot, kv, lane]),
                            )
                        };
                        sum = round(sum + round(left * right, wide), wide);
                    }
                    let mut held = logit(sum, scale, cap, wide);
                    if let Some(mask) = mask {
                        let mut index = [0_usize; RANK];
                        broadcast(&[image, query, slot], &mask, &mut index);
                        // SAFETY: the caller holds the mask.
                        let masked = unsafe {
                            load(&operands, &mask, &index[..mask.rank])
                        };
                        if mask.code == code::BOOL8 {
                            if masked == 0.0 {
                                return None;
                            }
                        } else {
                            held = round(held + masked, wide);
                        }
                    }
                    Some(held)
                };
                let sunk = sinks.map(|sinks| {
                    // SAFETY: the caller holds the sinks.
                    round(unsafe { load(&operands, &sinks, &[head]) }, wide)
                });
                let mut maximum = sunk.unwrap_or(f64::NEG_INFINITY);
                for slot in 0..valid {
                    if let Some(held) = score(slot) {
                        if held > maximum || held.is_nan() {
                            maximum = held;
                        }
                    }
                }
                let mut start = 0;
                while start < value_depth.max(1) {
                    let count = COLUMNS.min(value_depth - start);
                    let mut output = [0.0_f64; COLUMNS];
                    let mut total = 0.0_f64;
                    for slot in 0..valid {
                        let Some(held) = score(slot) else { continue };
                        let weight = exp(round(held - maximum, wide));
                        total = round(total + weight, wide);
                        for (lane, sum) in
                            output[..count].iter_mut().enumerate()
                        {
                            // SAFETY: the caller holds V.
                            let value = unsafe {
                                load(
                                    &operands,
                                    &v,
                                    &[image, slot, kv, start + lane],
                                )
                            };
                            *sum =
                                round(*sum + round(weight * value, wide), wide);
                        }
                    }
                    if let Some(sunk) = sunk {
                        total = round(
                            total + exp(round(sunk - maximum, wide)),
                            wide,
                        );
                    }
                    for (lane, sum) in output[..count].iter().enumerate() {
                        let answer = if total == 0.0 {
                            0.0
                        } else {
                            round(*sum / total, wide)
                        };
                        // SAFETY: the caller holds Y for writing.
                        if !unsafe {
                            encode(
                                &y,
                                y.offset(&[image, query, head, start + lane]),
                                answer,
                            )
                        } {
                            return status::UNANSWERED;
                        }
                    }
                    start += count;
                    if value_depth == 0 {
                        break;
                    }
                }
            }
        }
    }
    status::DONE
}

// ---------------------------------------------------------------------------
// Direct roads. Each answers one row the way its reference body does, with
// the same operations in the same order, over operands whose elements are
// binary32, bfloat16 or binary16 without block scales: runs are read through
// one reader chosen per operand instead of one decode per element. A row
// outside a road's reach takes the reference body.
// ---------------------------------------------------------------------------

/// Reads one element of a byte-aligned float encoding as binary32.
type Load = unsafe fn(*const u8, isize) -> f32;

/// Writes one binary32 value into one element of a float encoding.
type Store = unsafe fn(*mut u8, isize, f32);

/// The reader of one operand the direct roads read, and nothing for an
/// operand with a block scale or another encoding.
fn direct_load(view: &View) -> Option<Load> {
    if !view.bare() {
        return None;
    }
    match view.code {
        code::F32 => Some(<Single as Element>::read),
        code::BF16 => Some(<Brain as Element>::read),
        code::F16 => Some(<Half as Element>::read),
        _ => None,
    }
}

/// The writer of one operand the direct roads write.
fn direct_store(view: &View) -> Option<Store> {
    unsafe fn single(base: *mut u8, offset: isize, value: f32) {
        // SAFETY: the caller holds the element for writing.
        unsafe { put(base, offset * 4, value.to_le_bytes()) }
    }
    unsafe fn brain(base: *mut u8, offset: isize, value: f32) {
        // SAFETY: the caller holds the element for writing.
        unsafe { put(base, offset * 2, single_to_brain(value).to_le_bytes()) }
    }
    unsafe fn half(base: *mut u8, offset: isize, value: f32) {
        // SAFETY: the caller holds the element for writing.
        unsafe { put(base, offset * 2, single_to_half(value).to_le_bytes()) }
    }
    match view.code {
        code::F32 => Some(single),
        code::BF16 => Some(brain),
        code::F16 => Some(half),
        _ => None,
    }
}

/// How many binary32 values one direct road holds on its stack.
const HELD: usize = 4096;

/// The direct road of `Attend`: scores held once per query and head.
unsafe fn attend_direct(operands: &Operands) -> Option<u64> {
    let (q, k, v, y) = (
        operands.get(0)?,
        operands.get(1)?,
        operands.get(2)?,
        operands.get(3)?,
    );
    if operands.get(4).is_some()
        || y.wide()
        || q.rank != 4
        || k.rank != 4
        || v.rank != 4
        || y.rank != 4
    {
        return None;
    }
    let (read_q, read_k, read_v, write_y) = (
        direct_load(&q)?,
        direct_load(&k)?,
        direct_load(&v)?,
        direct_store(&y)?,
    );
    let sinks = operands.get(5);
    let read_sink = match sinks {
        Some(sinks) => Some(direct_load(&sinks)?),
        None => None,
    };
    let (positions, lengths) = (operands.get(6), operands.get(7));
    let scale = if operands.word(0) == 0 {
        1.0
    } else {
        operands.real(0)
    };
    let cap = operands.real(1);
    let window = usize::try_from(operands.word(2)).unwrap_or(0);
    let causal = operands.word(3) == 1;
    let [batch, queries, heads, depth] =
        [q.extents[0], q.extents[1], q.extents[2], q.extents[3]];
    let [keys, kv_heads, value_depth] =
        [k.extents[1], k.extents[2], v.extents[3]];
    if kv_heads == 0
        || heads % kv_heads != 0
        || k.extents[3] != depth
        || v.extents[1] != keys
        || v.extents[2] != kv_heads
        || y.extents[..4] != [batch, queries, heads, value_depth]
        || keys > HELD
        || depth > HELD
        || value_depth > COLUMNS
    {
        return None;
    }
    let group = heads / kv_heads;
    let scale32 = scale as f32;
    let mut query_row = [0.0_f32; HELD];
    let mut scores = [0.0_f32; HELD];
    let mut allowed = [false; HELD];
    let mut output = [0.0_f32; COLUMNS];
    for image in 0..batch {
        // SAFETY: the caller holds the lengths.
        let valid = lengths.map_or(keys, |lengths| unsafe {
            usize::try_from(decode_integer(
                lengths.code,
                lengths.base,
                lengths.offset(&[image]),
            ))
            .unwrap_or(0)
            .min(keys)
        });
        for query in 0..queries {
            // SAFETY: the caller holds the positions.
            let at = positions.map_or(
                (valid + query).saturating_sub(queries),
                |positions| unsafe {
                    usize::try_from(decode_integer(
                        positions.code,
                        positions.base,
                        positions.offset(&[image, query]),
                    ))
                    .unwrap_or(0)
                },
            );
            for head in 0..heads {
                let kv = head / group;
                let q_row = q.offset(&[image, query, head, 0]);
                for (lane, held) in query_row[..depth].iter_mut().enumerate() {
                    // SAFETY: the caller holds Q.
                    *held = unsafe {
                        read_q(q.base, q_row + lane as isize * q.strides[3])
                    };
                }
                let sunk = match (sinks, read_sink) {
                    // SAFETY: the caller holds the sinks.
                    (Some(sinks), Some(read)) => {
                        Some(unsafe { read(sinks.base, sinks.offset(&[head])) })
                    }
                    _ => None,
                };
                let mut maximum = sunk.unwrap_or(f32::NEG_INFINITY);
                for slot in 0..valid {
                    allowed[slot] = !(causal && slot > at
                        || window != 0 && slot + window <= at);
                    if !allowed[slot] {
                        continue;
                    }
                    let k_row = k.offset(&[image, slot, kv, 0]);
                    let mut sum = 0.0_f32;
                    for (lane, left) in query_row[..depth].iter().enumerate() {
                        // SAFETY: the caller holds K.
                        let right = unsafe {
                            read_k(k.base, k_row + lane as isize * k.strides[3])
                        };
                        sum += left * right;
                    }
                    let held = if cap != 0.0 {
                        logit(f64::from(sum), scale, cap, false) as f32
                    } else if scale != 1.0 {
                        sum * scale32
                    } else {
                        sum
                    };
                    scores[slot] = held;
                    if held > maximum || held.is_nan() {
                        maximum = held;
                    }
                }
                output[..value_depth].fill(0.0);
                let mut total = 0.0_f32;
                for slot in 0..valid {
                    if !allowed[slot] {
                        continue;
                    }
                    let weight = exp32(scores[slot] - maximum);
                    total += weight;
                    let v_row = v.offset(&[image, slot, kv, 0]);
                    for (lane, sum) in
                        output[..value_depth].iter_mut().enumerate()
                    {
                        // SAFETY: the caller holds V.
                        let value = unsafe {
                            read_v(v.base, v_row + lane as isize * v.strides[3])
                        };
                        *sum += weight * value;
                    }
                }
                if let Some(sunk) = sunk {
                    total += exp32(sunk - maximum);
                }
                let y_row = y.offset(&[image, query, head, 0]);
                for (lane, sum) in output[..value_depth].iter().enumerate() {
                    let answer = if total == 0.0 { 0.0 } else { *sum / total };
                    // SAFETY: the caller holds Y for writing.
                    unsafe {
                        write_y(
                            y.base,
                            y_row + lane as isize * y.strides[3],
                            answer,
                        )
                    };
                }
            }
        }
    }
    Some(status::DONE)
}

/// Walks every innermost row of an operand of rank one or more, handing the
/// element offset of the row's first element.
fn direct_rows(
    view: &View,
    mut each: impl FnMut(&[usize], isize) -> bool,
) -> bool {
    if view.rank == 0 || view.count() == 0 {
        return true;
    }
    let outer = view.rank - 1;
    let mut index = [0_usize; RANK];
    loop {
        if !each(&index[..view.rank], view.offset(&index[..view.rank])) {
            return false;
        }
        if !advance(&mut index[..outer], &view.extents[..outer]) {
            return true;
        }
    }
}

/// Whether two operands name the same extents.
fn alike(a: &View, b: &View) -> bool {
    a.rank == b.rank && a.extents[..a.rank] == b.extents[..b.rank]
}

/// The direct road of `Normalize` (RMS, no residual, no shift).
unsafe fn normalize_direct(operands: &Operands) -> Option<u64> {
    let (x, y) = (operands.get(0)?, operands.get(4)?);
    if operands.get(2).is_some()
        || operands.get(3).is_some()
        || operands.word(0) != norm::RMS
        || y.wide()
        || !alike(&x, &y)
    {
        return None;
    }
    let (read_x, write_y) = (direct_load(&x)?, direct_store(&y)?);
    let gamma = operands.get(1);
    let read_gamma = match gamma {
        Some(gamma)
            if gamma.rank >= 1
                && gamma.extents[gamma.rank - 1] == x.extents[x.rank - 1]
                && gamma.extents[..gamma.rank - 1]
                    .iter()
                    .all(|extent| *extent == 1) =>
        {
            Some(direct_load(&gamma)?)
        }
        Some(_) => return None,
        None => None,
    };
    let offset = operands.word(2) == 1;
    let epsilon = operands.real(1) as f32;
    let width = x.extents[x.rank - 1];
    let count = width as f32;
    let (x_step, y_step) = (x.strides[x.rank - 1], y.strides[y.rank - 1]);
    let gamma_step = gamma.map_or(0, |gamma| gamma.strides[gamma.rank - 1]);
    let gamma_base = gamma.map_or(::core::ptr::null_mut(), |gamma| gamma.base);
    let done = direct_rows(&x, |index, x_row| {
        let y_row = y.offset(index);
        let mut squares = 0.0_f32;
        for column in 0..width {
            // SAFETY: the caller holds X.
            let held =
                unsafe { read_x(x.base, x_row + column as isize * x_step) };
            squares += held * held;
        }
        let mean = squares / count;
        let inverse = 1.0 / core::f32::math::sqrt(mean + epsilon);
        for column in 0..width {
            // SAFETY: the caller holds X, the gain and Y.
            unsafe {
                let held = read_x(x.base, x_row + column as isize * x_step);
                let mut answer = held * inverse;
                if let Some(read) = read_gamma {
                    let mut scale =
                        read(gamma_base, column as isize * gamma_step);
                    if offset {
                        scale = 1.0 + scale;
                    }
                    answer *= scale;
                }
                write_y(y.base, y_row + column as isize * y_step, answer);
            }
        }
        true
    });
    done.then_some(status::DONE)
}

/// The direct road of `Softmax` (no mask, no soft-cap, not logarithmic).
unsafe fn softmax_direct(operands: &Operands) -> Option<u64> {
    let (x, y) = (operands.get(0)?, operands.get(3)?);
    if operands.get(1).is_some()
        || operands.real(1) != 0.0
        || operands.word(2) == 1
        || y.wide()
        || !alike(&x, &y)
    {
        return None;
    }
    let (read_x, write_y) = (direct_load(&x)?, direct_store(&y)?);
    let sink = operands.get(2);
    let read_sink = match sink {
        Some(sink) => Some(direct_load(&sink)?),
        None => None,
    };
    let scale = if operands.word(0) == 0 {
        1.0
    } else {
        operands.real(0)
    };
    let scale32 = scale as f32;
    let width = x.extents[x.rank - 1];
    let (x_step, y_step) = (x.strides[x.rank - 1], y.strides[y.rank - 1]);
    let logit = |value: f32| if scale != 1.0 { value * scale32 } else { value };
    let done = direct_rows(&x, |index, x_row| {
        let y_row = y.offset(index);
        let sunk = sink.zip(read_sink).map(|(sink, read)| {
            let mut at = [0_usize; RANK];
            broadcast(&index[..x.rank - 1], &sink, &mut at);
            // SAFETY: the caller holds the sink.
            unsafe { read(sink.base, sink.offset(&at[..sink.rank])) }
        });
        let mut maximum = sunk.unwrap_or(f32::NEG_INFINITY);
        for column in 0..width {
            // SAFETY: the caller holds X.
            let held = logit(unsafe {
                read_x(x.base, x_row + column as isize * x_step)
            });
            if held > maximum || held.is_nan() {
                maximum = held;
            }
        }
        let mut total = 0.0_f32;
        for column in 0..width {
            // SAFETY: the caller holds X.
            let held = logit(unsafe {
                read_x(x.base, x_row + column as isize * x_step)
            });
            total += exp32(held - maximum);
        }
        if let Some(sunk) = sunk {
            total += exp32(sunk - maximum);
        }
        for column in 0..width {
            // SAFETY: the caller holds X and Y.
            unsafe {
                let held =
                    logit(read_x(x.base, x_row + column as isize * x_step));
                write_y(
                    y.base,
                    y_row + column as isize * y_step,
                    exp32(held - maximum) / total,
                );
            }
        }
        true
    });
    done.then_some(status::DONE)
}

/// The direct road of `MapUnary` over operands of equal extents.
unsafe fn map_unary_direct(operands: &Operands) -> Option<u64> {
    let (x, y) = (operands.get(0)?, operands.get(1)?);
    if y.wide() || !alike(&x, &y) {
        return None;
    }
    let (read_x, write_y) = (direct_load(&x)?, direct_store(&y)?);
    let op = operands.word(0);
    let (first, second) = (operands.real(1), operands.real(2));
    unary_value(op, 0.0, first, second, false)?;
    let width = x.extents[x.rank.max(1) - 1];
    let (x_step, y_step) = if x.rank == 0 {
        (0, 0)
    } else {
        (x.strides[x.rank - 1], y.strides[y.rank - 1])
    };
    if x.rank == 0 {
        // SAFETY: the caller holds the scalar operands.
        unsafe {
            let value = f64::from(read_x(x.base, 0));
            write_y(
                y.base,
                0,
                unary_value(op, value, first, second, false)? as f32,
            );
        }
        return Some(status::DONE);
    }
    let mut answered = true;
    let done = direct_rows(&x, |index, x_row| {
        let y_row = y.offset(index);
        for column in 0..width {
            // SAFETY: the caller holds X and Y.
            unsafe {
                let value =
                    f64::from(read_x(x.base, x_row + column as isize * x_step));
                let Some(answer) = unary_value(op, value, first, second, false)
                else {
                    answered = false;
                    return false;
                };
                write_y(
                    y.base,
                    y_row + column as isize * y_step,
                    answer as f32,
                );
            }
        }
        true
    });
    (done && answered).then_some(status::DONE)
}

/// The direct road of `Gated` over operands of equal extents.
unsafe fn gated_direct(operands: &Operands) -> Option<u64> {
    let (g, u, y) = (operands.get(0)?, operands.get(1)?, operands.get(2)?);
    if y.wide()
        || !alike(&g, &y)
        || !alike(&u, &y)
        || operands.word(0) != activation::SILU
    {
        return None;
    }
    let (read_g, read_u, write_y) =
        (direct_load(&g)?, direct_load(&u)?, direct_store(&y)?);
    let beta = if operands.word(1) == 0 {
        1.0
    } else {
        operands.real(1)
    };
    let (g_max, u_min, u_max) =
        (operands.real(2), operands.real(3), operands.real(4));
    let offset = operands.real(5);
    let (beta32, g_max32, u_min32, u_max32, offset32) = (
        beta as f32,
        g_max as f32,
        u_min as f32,
        u_max as f32,
        offset as f32,
    );
    let width = g.extents[g.rank.max(1) - 1];
    if g.rank == 0 {
        return None;
    }
    let (g_step, u_step, y_step) = (
        g.strides[g.rank - 1],
        u.strides[u.rank - 1],
        y.strides[y.rank - 1],
    );
    let done = direct_rows(&g, |index, g_row| {
        let (u_row, y_row) = (u.offset(index), y.offset(index));
        for column in 0..width {
            // SAFETY: the caller holds G, U and Y.
            unsafe {
                let mut gate = read_g(g.base, g_row + column as isize * g_step);
                let mut up = read_u(u.base, u_row + column as isize * u_step);
                if !g_max.is_nan() {
                    gate = gate.min(g_max32);
                }
                if !u_min.is_nan() {
                    up = up.max(u_min32);
                }
                if !u_max.is_nan() {
                    up = up.min(u_max32);
                }
                let scaled = if beta == 1.0 { gate } else { beta32 * gate };
                let activated = gate / (1.0 + exp32(-scaled));
                let value = if offset != 0.0 { up + offset32 } else { up };
                write_y(
                    y.base,
                    y_row + column as isize * y_step,
                    activated * value,
                );
            }
        }
        true
    });
    done.then_some(status::DONE)
}

/// The direct road of `Gather` in its take form along the outermost axis.
unsafe fn gather_direct(operands: &Operands) -> Option<u64> {
    let (table, index, y) =
        (operands.get(0)?, operands.get(1)?, operands.get(2)?);
    if operands.word(0) != 0
        || operands.word(2) != indexing::TAKE
        || table.rank != 2
        || index.rank != 1
        || y.rank != 2
        || y.extents[1] != table.extents[1]
        || y.extents[0] != index.extents[0]
    {
        return None;
    }
    if table.code == y.code {
        return None;
    }
    let (read_table, write_y) = (direct_load(&table)?, direct_store(&y)?);
    let policy = operands.word(1);
    let (rows, width) = (table.extents[0] as i64, table.extents[1]);
    for at in 0..index.extents[0] {
        // SAFETY: the caller holds the index operand.
        let held = unsafe {
            decode_integer(index.code, index.base, index.offset(&[at]))
        };
        let held = if held < 0 { held + rows } else { held };
        let row = if (0..rows).contains(&held) {
            held
        } else {
            match policy {
                outside::ZERO => -1,
                outside::CLAMP => held.clamp(0, rows - 1),
                _ => return Some(status::INDEX),
            }
        };
        let y_row = y.offset(&[at, 0]);
        for column in 0..width {
            // SAFETY: the caller holds the table and Y.
            unsafe {
                let value = if row < 0 {
                    0.0
                } else {
                    read_table(
                        table.base,
                        table.offset(&[row as usize, column]),
                    )
                };
                write_y(y.base, y_row + column as isize * y.strides[1], value);
            }
        }
    }
    Some(status::DONE)
}

/// The direct road of `Reduce` folding every axis of one operand by sum or
/// maximum.
unsafe fn reduce_direct(operands: &Operands) -> Option<u64> {
    let (x, y) = (operands.get(0)?, operands.get(1)?);
    let op = operands.word(0);
    let every_axis = (1_u64 << x.rank) - 1;
    if !matches!(op, fold::SUM | fold::MAX)
        || operands.word(1) & every_axis != every_axis
        || y.wide()
        || x.wide()
        || x.rank != 1
        || x.extents[0] == 0
    {
        return None;
    }
    let (read_x, write_y) = (direct_load(&x)?, direct_store(&y)?);
    let mut sum = 0.0_f32;
    let mut best: Option<f32> = None;
    for at in 0..x.extents[0] {
        // SAFETY: the caller holds X.
        let value = unsafe { read_x(x.base, at as isize * x.strides[0]) };
        if op == fold::SUM {
            sum += value;
        } else if best.is_none_or(|held| {
            value > held || (value.is_nan() && !held.is_nan())
        }) {
            best = Some(value);
        }
    }
    let answer = if op == fold::SUM {
        sum
    } else {
        best.unwrap_or(f32::NAN)
    };
    // SAFETY: the caller holds Y for writing.
    unsafe { write_y(y.base, 0, answer) };
    Some(status::DONE)
}

/// The direct road of `Rotate` over operands of equal extents.
unsafe fn rotate_direct(operands: &Operands) -> Option<u64> {
    let (x, cos, sin, y) = (
        operands.get(0)?,
        operands.get(1)?,
        operands.get(2)?,
        operands.get(3)?,
    );
    if y.wide() || !alike(&x, &y) || x.rank == 0 {
        return None;
    }
    let (read_x, read_cos, read_sin, write_y) = (
        direct_load(&x)?,
        direct_load(&cos)?,
        direct_load(&sin)?,
        direct_store(&y)?,
    );
    let layout = operands.word(0);
    let width = x.extents[x.rank - 1];
    let rotary = match operands.word(1) {
        0 => width,
        held => usize::try_from(held).unwrap_or(width).min(width),
    };
    if rotary % 2 != 0
        || !matches!(layout, pairs::SPLIT_HALF | pairs::INTERLEAVED)
    {
        return None;
    }
    let half = rotary / 2;
    let (x_step, y_step) = (x.strides[x.rank - 1], y.strides[y.rank - 1]);
    let done = direct_rows(&x, |index, x_row| {
        let y_row = y.offset(index);
        let mut at = [0_usize; RANK];
        let mut full = [0_usize; RANK];
        full[..x.rank].copy_from_slice(index);
        for pair in 0..half {
            let (left, right) = if layout == pairs::SPLIT_HALF {
                (pair, pair + half)
            } else {
                (2 * pair, 2 * pair + 1)
            };
            full[x.rank - 1] = pair;
            // SAFETY: the caller holds the tables, X and Y.
            unsafe {
                broadcast(&full[..x.rank], &cos, &mut at);
                let c = read_cos(cos.base, cos.offset(&at[..cos.rank]));
                broadcast(&full[..x.rank], &sin, &mut at);
                let s = read_sin(sin.base, sin.offset(&at[..sin.rank]));
                let l = read_x(x.base, x_row + left as isize * x_step);
                let r = read_x(x.base, x_row + right as isize * x_step);
                write_y(y.base, y_row + left as isize * y_step, l * c - r * s);
                write_y(y.base, y_row + right as isize * y_step, r * c + l * s);
            }
        }
        for column in rotary..width {
            // SAFETY: the caller holds X and Y.
            unsafe {
                let held = read_x(x.base, x_row + column as isize * x_step);
                write_y(y.base, y_row + column as isize * y_step, held);
            }
        }
        true
    });
    done.then_some(status::DONE)
}

/// The direct road of `TopK` over binary32 rows.
unsafe fn top_k_direct(operands: &Operands) -> Option<u64> {
    let x = operands.get(0)?;
    let (values, indices) = (operands.get(1), operands.get(2));
    if x.rank == 0 || values.is_none() && indices.is_none() {
        return None;
    }
    let read_x = direct_load(&x)?;
    let write_values = match values {
        Some(values) => Some(direct_store(&values)?),
        None => None,
    };
    let k = usize::try_from(operands.word(0)).ok()?;
    let largest = operands.word(1) != 0;
    let width = x.extents[x.rank - 1];
    if k > width {
        return None;
    }
    let before = |a: f32, b: f32| -> bool {
        if largest {
            (a.is_nan() && !b.is_nan()) || a > b
        } else {
            (b.is_nan() && !a.is_nan()) || a < b
        }
    };
    let step = x.strides[x.rank - 1];
    let done = direct_rows(&x, |index, x_row| {
        let mut full = [0_usize; RANK];
        full[..x.rank].copy_from_slice(index);
        let mut taken: Option<(f32, usize)> = None;
        for rank in 0..k {
            let mut best: Option<(f32, usize)> = None;
            for column in 0..width {
                // SAFETY: the caller holds X.
                let value =
                    unsafe { read_x(x.base, x_row + column as isize * step) };
                let after = match taken {
                    None => true,
                    Some((held, at)) => {
                        before(held, value)
                            || (!before(value, held) && column > at)
                    }
                };
                if after && best.is_none_or(|(held, _)| before(value, held)) {
                    best = Some((value, column));
                }
            }
            let Some((value, column)) = best else {
                return false;
            };
            taken = Some((value, column));
            full[x.rank - 1] = rank;
            // SAFETY: the caller holds the outputs for writing.
            unsafe {
                if let (Some(values), Some(write)) = (values, write_values) {
                    write(
                        values.base,
                        values.offset(&full[..values.rank]),
                        value,
                    );
                }
                if let Some(indices) = indices {
                    encode_integer(
                        &indices,
                        indices.offset(&full[..indices.rank]),
                        column as i64,
                    );
                }
            }
        }
        true
    });
    done.then_some(status::DONE)
}

// ---------------------------------------------------------------------------
// The math module's own operations over slices, each one row.
// ---------------------------------------------------------------------------

/// The guest address of one slice's first element.
#[inline]
#[must_use]
pub fn address<T>(values: &[T]) -> u64 {
    values.as_ptr() as usize as u64
}

/// The byte offset of element `start` in one encoding, and nothing where
/// `start` falls inside a block.
fn element_bytes(code: u64, start: usize) -> Option<usize> {
    let (per, size) = match code {
        code::F64 | code::I64 => (1, 8),
        code::F32 | code::I32 => (1, 4),
        code::BF16 | code::F16 | code::I16 => (1, 2),
        code::E2M1 | code::I4 | code::U4 => (2, 1),
        code::Q4_0 => (32, 18),
        code::Q8_0 => (32, 34),
        _ => (1, 1),
    };
    (start % per == 0).then(|| start / per * size)
}

/// `output = weight · input + bias` with `weight` output-major, through
/// the `Gemm` row. `None` where the weights carry no operator-row code and
/// are read by their own decoder; otherwise the projection's answer, `None`
/// for disagreeing lengths.
pub fn project<E: super::weights::Encoding>(
    weight: &super::weights::Weights<'_, E>,
    input: &[f32],
    bias: Option<&[f32]>,
    output: &mut [f32],
) -> Option<Option<()>> {
    let encoding = weight.code()?;
    let (depth, width) = (input.len() as u64, output.len() as u64);
    if weight.len() as u64 != depth * width
        || bias.is_some_and(|bias| bias.len() != output.len())
    {
        return Some(None);
    }
    let mut operands = [Operand::ABSENT; 8];
    operands[0] =
        Operand::dense(address(input), code::F32, &[1, depth], role::READ);
    operands[1] = Operand::strided(
        address(weight.bytes()),
        encoding,
        &[depth, width],
        &[1, depth as i64],
        role::READ,
    );
    operands[2] =
        Operand::dense(address(output), code::F32, &[1, width], role::WRITE);
    if let Some(bias) = bias {
        operands[3] =
            Operand::dense(address(bias), code::F32, &[1, width], role::READ);
    }
    let descriptor = GemmDescriptor::new(operands, [scalar(1.0), 0]);
    Some((descriptor.execute() == status::DONE).then_some(()))
}

/// Decodes `output.len()` elements of `bytes` in encoding `encoding`,
/// starting at element `start`, through the `Convert` row.
pub fn convert_into(
    bytes: &[u8],
    encoding: u64,
    start: usize,
    output: &mut [f32],
) -> Option<()> {
    let offset = element_bytes(encoding, start)?;
    let source = bytes.get(offset..)?;
    let mut operands = [Operand::ABSENT; 4];
    operands[0] = Operand::dense(
        address(source),
        encoding,
        &[output.len() as u64],
        role::READ,
    );
    operands[1] = Operand::dense(
        address(output),
        code::F32,
        &[output.len() as u64],
        role::WRITE,
    );
    let descriptor = ConvertDescriptor::new(operands, [0]);
    (descriptor.execute() == status::DONE).then_some(())
}

/// Decodes `output.len()` micro-scaled values starting at element `start`
/// (a whole block), from a plane of E2M1 codes and a plane of E8M0 block
/// exponents, through the `Convert` row.
pub fn convert_micro_scaled(
    codes: &[u8],
    exponents: &[u8],
    start: usize,
    output: &mut [f32],
) -> Option<()> {
    if start % 32 != 0 || output.len() % 32 != 0 {
        return None;
    }
    let codes = codes.get(start / 2..)?;
    let exponents = exponents.get(start / 32..)?;
    let count = output.len() as u64;
    let mut operands = [Operand::ABSENT; 4];
    operands[0] =
        Operand::dense(address(codes), code::E2M1, &[count], role::READ)
            .scaled(2);
    operands[1] =
        Operand::dense(address(output), code::F32, &[count], role::WRITE);
    operands[2] = Operand::dense(
        address(exponents),
        code::E8M0,
        &[count / 32],
        role::READ,
    );
    let descriptor = ConvertDescriptor::new(operands, [0]);
    (descriptor.execute() == status::DONE).then_some(())
}

/// Applies one `MapUnary` operation to every element of `values` in place.
pub fn map_in_place(
    values: &mut [f32],
    op: u64,
    first: f64,
    second: f64,
) -> Option<()> {
    let count = values.len() as u64;
    let mut operands = [Operand::ABSENT; 3];
    operands[0] =
        Operand::dense(address(values), code::F32, &[count], role::READ);
    operands[1] =
        Operand::dense(address(values), code::F32, &[count], role::WRITE);
    let descriptor =
        MapUnaryDescriptor::new(operands, [op, scalar(first), scalar(second)]);
    (descriptor.execute() == status::DONE).then_some(())
}

/// Folds every element of `values` with one `Reduce` fold.
pub fn fold_values(values: &[f32], fold: u64) -> Option<f32> {
    let mut answer = [0.0_f32; 1];
    let mut operands = [Operand::ABSENT; 2];
    operands[0] = Operand::dense(
        address(values),
        code::F32,
        &[values.len() as u64],
        role::READ,
    );
    operands[1] =
        Operand::dense(address(&answer), code::F32, &[1], role::WRITE);
    let descriptor = ReduceDescriptor::new(operands, [fold, 1]);
    let done = descriptor.execute() == status::DONE;
    // SAFETY: the row wrote the answer through its address; the read is
    // volatile so the value the row wrote is the value answered.
    let held = unsafe { ::core::ptr::read_volatile(answer.as_mut_ptr()) };
    done.then_some(held)
}
