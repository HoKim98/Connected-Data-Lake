//! Every constant of this crate.

use ::polytime_core::ir::{Atomic, Binary, Compare, Convert, Unary};
use ::pulley_interpreter::{AddrO32, FReg, XReg, encode};

use crate::write::{Comparison, Encoder, Operation};

/// The Pulley operation over 64 bits of each atomic read-modify-write, `Swap`
/// writing the value as it stands.
pub(crate) const ATOMICS: [(Atomic, Operation<XReg>); 5] = [
    (Atomic::Add, encode::xadd64),
    (Atomic::Sub, encode::xsub64),
    (Atomic::And, encode::xband64),
    (Atomic::Or, encode::xbor64),
    (Atomic::Xor, encode::xbxor64),
];

/// The Pulley operation of each conversion from 32 to 64 bits of an integer.
pub(crate) const EXTENSIONS: [(Convert, Encoder<XReg, XReg>); 2] = [
    (Convert::ExtendS, encode::sext32),
    (Convert::ExtendU, encode::zext32),
];

/// The Pulley operation of each operation on two floats, over 32 and over 64
/// bits.
pub(crate) const FLOAT_BINARY: [(Binary, [Operation<FReg>; 2]); 7] = [
    (Binary::Add, [encode::fadd32, encode::fadd64]),
    (Binary::Sub, [encode::fsub32, encode::fsub64]),
    (Binary::Mul, [encode::fmul32, encode::fmul64]),
    (Binary::Div, [encode::fdiv32, encode::fdiv64]),
    (Binary::Min, [encode::fminimum32, encode::fminimum64]),
    (Binary::Max, [encode::fmaximum32, encode::fmaximum64]),
    (Binary::Copysign, [encode::fcopysign32, encode::fcopysign64]),
];

/// The Pulley operation of each comparison of floats, over 32 and over 64
/// bits, each comparison of `SWAPS` taking its operands traded.
pub(crate) const FLOAT_COMPARE: [(Compare, [Comparison; 2]); 6] = [
    (Compare::Eq, [encode::feq32, encode::feq64]),
    (Compare::Ne, [encode::fneq32, encode::fneq64]),
    (Compare::Lt, [encode::flt32, encode::flt64]),
    (Compare::Gt, [encode::flt32, encode::flt64]),
    (Compare::Le, [encode::flteq32, encode::flteq64]),
    (Compare::Ge, [encode::flteq32, encode::flteq64]),
];

/// The Pulley operation of each operation on one float, over 32 and over 64
/// bits.
pub(crate) const FLOAT_UNARY: [(Unary, [Encoder<FReg, FReg>; 2]); 7] = [
    (Unary::Abs, [encode::fabs32, encode::fabs64]),
    (Unary::Neg, [encode::fneg32, encode::fneg64]),
    (Unary::Sqrt, [encode::fsqrt32, encode::fsqrt64]),
    (Unary::Ceil, [encode::fceil32, encode::fceil64]),
    (Unary::Floor, [encode::ffloor32, encode::ffloor64]),
    (Unary::Trunc, [encode::ftrunc32, encode::ftrunc64]),
    (Unary::Nearest, [encode::fnearest32, encode::fnearest64]),
];

/// The Pulley operation of each conversion of an integer to a float, to 32
/// and to 64 bits, each from 32 and from 64 bits.
pub(crate) const FLOATINGS: [(Convert, [[Encoder<FReg, XReg>; 2]; 2]); 2] = [
    (
        Convert::FloatS,
        [
            [encode::f32_from_x32_s, encode::f32_from_x64_s],
            [encode::f64_from_x32_s, encode::f64_from_x64_s],
        ],
    ),
    (
        Convert::FloatU,
        [
            [encode::f32_from_x32_u, encode::f32_from_x64_u],
            [encode::f64_from_x32_u, encode::f64_from_x64_u],
        ],
    ),
];

/// The Pulley register that holds the address of the frame of the open
/// record: the slots of its registers lie below it, and its link above it.
pub(crate) const FRAME: XReg = XReg::x28;

/// The Pulley operation of each operation on two integers, over 32 and over
/// 64 bits.
pub(crate) const INTEGER_BINARY: [(Binary, [Operation<XReg>; 2]); 15] = [
    (Binary::Add, [encode::xadd32, encode::xadd64]),
    (Binary::Sub, [encode::xsub32, encode::xsub64]),
    (Binary::Mul, [encode::xmul32, encode::xmul64]),
    (Binary::DivS, [encode::xdiv32_s, encode::xdiv64_s]),
    (Binary::DivU, [encode::xdiv32_u, encode::xdiv64_u]),
    (Binary::RemS, [encode::xrem32_s, encode::xrem64_s]),
    (Binary::RemU, [encode::xrem32_u, encode::xrem64_u]),
    (Binary::And, [encode::xband32, encode::xband64]),
    (Binary::Or, [encode::xbor32, encode::xbor64]),
    (Binary::Xor, [encode::xbxor32, encode::xbxor64]),
    (Binary::Shl, [encode::xshl32, encode::xshl64]),
    (Binary::ShrS, [encode::xshr32_s, encode::xshr64_s]),
    (Binary::ShrU, [encode::xshr32_u, encode::xshr64_u]),
    (Binary::Rotl, [encode::xrotl32, encode::xrotl64]),
    (Binary::Rotr, [encode::xrotr32, encode::xrotr64]),
];

/// The Pulley operation of each comparison of integers, over 32 and over 64
/// bits, each comparison of `SWAPS` taking its operands traded.
pub(crate) const INTEGER_COMPARE: [(Compare, [Operation<XReg>; 2]); 10] = [
    (Compare::Eq, [encode::xeq32, encode::xeq64]),
    (Compare::Ne, [encode::xneq32, encode::xneq64]),
    (Compare::LtS, [encode::xslt32, encode::xslt64]),
    (Compare::LtU, [encode::xult32, encode::xult64]),
    (Compare::GtS, [encode::xslt32, encode::xslt64]),
    (Compare::GtU, [encode::xult32, encode::xult64]),
    (Compare::LeS, [encode::xslteq32, encode::xslteq64]),
    (Compare::LeU, [encode::xulteq32, encode::xulteq64]),
    (Compare::GeS, [encode::xslteq32, encode::xslteq64]),
    (Compare::GeU, [encode::xulteq32, encode::xulteq64]),
];

/// The Pulley operation of each operation on one integer, over 32 and over 64
/// bits; `Eqz` answers the mask of a value other than zero.
pub(crate) const INTEGER_UNARY: [(Unary, [Encoder<XReg, XReg>; 2]); 7] = [
    (Unary::Clz, [encode::xclz32, encode::xclz64]),
    (Unary::Ctz, [encode::xctz32, encode::xctz64]),
    (Unary::Popcnt, [encode::xpopcnt32, encode::xpopcnt64]),
    (Unary::Eqz, [encode::xbmask32, encode::xbmask64]),
    (Unary::Extend8S, [encode::sext8, encode::sext8]),
    (Unary::Extend16S, [encode::sext16, encode::sext16]),
    (Unary::Extend32S, [encode::sext32, encode::sext32]),
];

/// The bytes of the link of a frame, which holds the address of the frame of
/// the caller and the address the record returns to, one host pointer each.
pub(crate) const LINK: i32 = usize::BITS.cast_signed() / 4;

/// The Pulley load of 1, 2, 4 and 8 bytes, each narrow load writing the low
/// 32 bits of its register.
pub(crate) const LOADS: [Encoder<XReg, AddrO32>; 4] = [
    encode::xload8_u32_o32,
    encode::xload16le_u32_o32,
    encode::xload32le_o32,
    encode::xload64le_o32,
];

/// The Pulley register that holds the address of the context the open record
/// steps on: the base and the bound of a linear memory.
pub(crate) const PLACE: XReg = XReg::x29;

/// The Pulley operation of each conversion between floats.
pub(crate) const RESIZES: [(Convert, Encoder<FReg, FReg>); 2] = [
    (Convert::Demote, encode::f32_from_f64),
    (Convert::Promote, encode::f64_from_f32),
];

/// The bytes one slot of a frame spans, which holds one register or one word
/// of an area.
pub(crate) const SLOT: i32 = 8;

/// The bytes of the stack the Pulley interpreter steps a run on.
pub(crate) const STACK: usize = 1 << 20;

/// The Pulley store of 1, 2, 4 and 8 bytes.
pub(crate) const STORES: [Encoder<AddrO32, XReg>; 4] = [
    encode::xstore8_o32,
    encode::xstore16le_o32,
    encode::xstore32le_o32,
    encode::xstore64le_o32,
];

/// The comparisons that answer the comparison of their operands traded,
/// `a > b` as `b < a` and `a >= b` as `b <= a`.
pub(crate) const SWAPS: [Compare; 6] = [
    Compare::GtS,
    Compare::GtU,
    Compare::Gt,
    Compare::GeS,
    Compare::GeU,
    Compare::Ge,
];

/// The Pulley operation of each conversion of a float to an integer, to 32
/// and to 64 bits, each from 32 and from 64 bits.
pub(crate) const TRUNCATIONS: [(Convert, [[Encoder<XReg, FReg>; 2]; 2]); 4] = [
    (
        Convert::TruncS,
        [
            [encode::x32_from_f32_s, encode::x32_from_f64_s],
            [encode::x64_from_f32_s, encode::x64_from_f64_s],
        ],
    ),
    (
        Convert::TruncU,
        [
            [encode::x32_from_f32_u, encode::x32_from_f64_u],
            [encode::x64_from_f32_u, encode::x64_from_f64_u],
        ],
    ),
    (
        Convert::TruncSatS,
        [
            [encode::x32_from_f32_s_sat, encode::x32_from_f64_s_sat],
            [encode::x64_from_f32_s_sat, encode::x64_from_f64_s_sat],
        ],
    ),
    (
        Convert::TruncSatU,
        [
            [encode::x32_from_f32_u_sat, encode::x32_from_f64_u_sat],
            [encode::x64_from_f32_u_sat, encode::x64_from_f64_u_sat],
        ],
    ),
];

/// The Pulley extension of the low 1, 2 and 4 bytes of a register to 64 bits,
/// with zero bits and with their sign.
pub(crate) const WIDENS: [[Encoder<XReg, XReg>; 2]; 3] = [
    [encode::zext8, encode::sext8],
    [encode::zext16, encode::sext16],
    [encode::zext32, encode::sext32],
];
