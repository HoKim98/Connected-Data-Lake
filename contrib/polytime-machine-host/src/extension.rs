//! The engines of the extension functions the host machine accelerates: each
//! function of the math, matrix, cipher and vector sets runs as the host
//! processor spells it, over the values its record takes and copies of the
//! regions of linear memory they name, each function of the memory set runs
//! over linear memory itself through the vector code of the host, and each
//! row of the operator set runs the reference body the host compiles over
//! its descriptor and operands in linear memory. A region past the end of
//! linear memory, a product whose extents reach past its matrices, a lane
//! past the lanes of its vector and an operand past the end of linear memory
//! trap before the function runs.

use ::alloc::{vec, vec::Vec};
use ::core::{mem::size_of, ops::Range, ptr};

use ::polyasm_plugin_cipher as cipher;
use ::polyasm_plugin_math as math;
use ::polyasm_plugin_matrix::{self as matrix, Shape};
use ::polyasm_plugin_memory as memory;
use ::polyasm_plugin_operator as operator;
use ::polyasm_plugin_vector::{self as vector, U8x16};
use ::polytime_core::{
    Result,
    ir::{Extension, Record, Register, Type},
};
use ::wasm_direct_core::{
    error::{bail, error},
    math::{
        kernel::{
            self, ATTRIBUTES, OPERAND_WORDS, OPERANDS, RANK, code, role, row,
            status,
        },
        op,
    },
    primitive::{ShortPrimitive, U64Primitive},
};
use ::zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::{
    consts::{BINARY, DESCRIPTOR, LANES, UNARY},
    engine,
};

/// One extension function the host machine accelerates, by its set.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Function {
    /// A function of the math set.
    Math(math::Name),
    /// A function of the matrix set.
    Matrix(matrix::Name),
    /// A function of the cipher set.
    Cipher(cipher::Name),
    /// A function of the vector set.
    Vector(vector::Name),
    /// A function of the memory set.
    Memory(memory::Name),
    /// A row of the operator set.
    Operator(operator::Name),
}

impl Function {
    /// Answers the function `extension` names, where the host machine
    /// accelerates its set.
    pub(crate) fn of(extension: &Extension) -> Option<Self> {
        let Extension { namespace, name } = extension;
        match namespace.as_str() {
            math::consts::NAMESPACE => name.parse().ok().map(Self::Math),
            matrix::consts::NAMESPACE => name.parse().ok().map(Self::Matrix),
            cipher::consts::NAMESPACE => name.parse().ok().map(Self::Cipher),
            vector::consts::NAMESPACE => name.parse().ok().map(Self::Vector),
            memory::consts::NAMESPACE => name.parse().ok().map(Self::Memory),
            operator::consts::NAMESPACE => {
                name.parse().ok().map(Self::Operator)
            }
            _ => None,
        }
    }

    /// Answers whether the parameters and the results of `record` take the
    /// shape of the function, which the record of a function of the memory
    /// set leaves where the LTO of an image rewrites its callers, and the
    /// record of a function of the vector set where it answers the lanes of
    /// a vector.
    pub(crate) fn fits(self, record: &Record) -> bool {
        match self {
            Self::Memory(name) => {
                name.shape() == (record.parameters.len(), record.results.len())
            }
            Self::Vector(_) => record.results.len() < 2,
            _ => true,
        }
    }

    /// Runs the function over linear memory and the type and the bits of
    /// each parameter of its record, and answers the bits of each value it
    /// returns.
    pub(crate) fn run(
        self,
        linear: &mut [u8],
        words: &[(Type, u64)],
    ) -> Result<[Option<u64>; 2]> {
        let mut call = Call {
            linear,
            words,
            answer: [None; 2],
        };
        match self {
            Self::Math(name) => match name {
                math::Name::ExpF32 => call.run1(math::__exp_f32),
                math::Name::SoftmaxF32 => call.softmax(math::__softmax_f32),
                math::Name::ExpF64 => call.run1(math::__exp_f64),
                math::Name::SoftmaxF64 => call.softmax(math::__softmax_f64),
                math::Name::SinF32 => call.run1(math::__sin_f32),
                math::Name::CosF32 => call.run1(math::__cos_f32),
                math::Name::SinF64 => call.run1(math::__sin_f64),
                math::Name::CosF64 => call.run1(math::__cos_f64),
                math::Name::PowF32 => call.run2(math::__pow_f32),
                math::Name::PowF64 => call.run2(math::__pow_f64),
                math::Name::PowersF32 => call.powers(math::__powers_f32),
                math::Name::PowersF64 => call.powers(math::__powers_f64),
            },
            Self::Matrix(name) => match name {
                matrix::Name::DotI32 => call.dot(matrix::__dot_i32),
                matrix::Name::AxpyI32 => call.axpy(matrix::__axpy_i32),
                matrix::Name::GemmI32 => call.gemm(matrix::__gemm_i32),
                matrix::Name::SumI32 => call.sum(matrix::__sum_i32),
                matrix::Name::DotI64 => call.dot(matrix::__dot_i64),
                matrix::Name::AxpyI64 => call.axpy(matrix::__axpy_i64),
                matrix::Name::GemmI64 => call.gemm(matrix::__gemm_i64),
                matrix::Name::SumI64 => call.sum(matrix::__sum_i64),
                matrix::Name::DotF32 => call.dot(matrix::__dot_f32),
                matrix::Name::AxpyF32 => call.axpy(matrix::__axpy_f32),
                matrix::Name::GemmF32 => call.gemm(matrix::__gemm_f32),
                matrix::Name::SumF32 => call.sum(matrix::__sum_f32),
                matrix::Name::DotF64 => call.dot(matrix::__dot_f64),
                matrix::Name::AxpyF64 => call.axpy(matrix::__axpy_f64),
                matrix::Name::GemmF64 => call.gemm(matrix::__gemm_f64),
                matrix::Name::SumF64 => call.sum(matrix::__sum_f64),
            },
            Self::Cipher(name) => match name {
                cipher::Name::AesEncryptRound => {
                    call.run2(cipher::__aes_encrypt_round)
                }
                cipher::Name::AesEncryptLast => {
                    call.run2(cipher::__aes_encrypt_last)
                }
                cipher::Name::AesDecryptRound => {
                    call.run2(cipher::__aes_decrypt_round)
                }
                cipher::Name::AesDecryptLast => {
                    call.run2(cipher::__aes_decrypt_last)
                }
                cipher::Name::AesInverseMixColumns => {
                    call.run1(cipher::__aes_inverse_mix_columns)
                }
                cipher::Name::AesKeyAssist => {
                    call.run2(cipher::__aes_key_assist)
                }
                cipher::Name::ChachaQuarterRound => {
                    call.run1(cipher::__chacha_quarter_round)
                }
                cipher::Name::ChachaDoubleRound => {
                    call.run1(cipher::__chacha_double_round)
                }
                cipher::Name::Crc32 => call.crc(cipher::__crc32),
            },
            Self::Vector(name) => self::vectors(&mut call, name),
            Self::Memory(name) => call.memory(name),
            Self::Operator(_) => call.operator(),
        }?;
        Ok(call.answer)
    }
}

/// Runs the function of the vector set `name` names over `call`, each name
/// with the form of its arguments: `run1` to `run3` for the arrays and the
/// scalars, `extract` and `replace` for a lane of the vector of the lanes
/// they name, `shuffle` for lanes of two vectors, `elements`, `pairs` and
/// `fold` for slices, `gather` for the elements of indices and `summed` for
/// their sum.
macro_rules! vector {
    ($(
        $variant:ident = $name:ident: $form:ident $(($lanes:literal))?;
    )+) => {
        fn vectors(call: &mut Call<'_>, name: vector::Name) -> Result<()> {
            match name {
                $(vector::Name::$variant => {
                    call.$form($($lanes,)? vector::${concat(__, $name)})
                })+
            }
        }
    };
}

vector! {
    I8x16Shuffle = i8x16_shuffle: shuffle;
    I8x16Swizzle = i8x16_swizzle: run2;
    I8x16Splat = i8x16_splat: run1;
    I16x8Splat = i16x8_splat: run1;
    I32x4Splat = i32x4_splat: run1;
    I64x2Splat = i64x2_splat: run1;
    F32x4Splat = f32x4_splat: run1;
    F64x2Splat = f64x2_splat: run1;
    I8x16ExtractLaneS = i8x16_extract_lane_s: extract(16);
    I8x16ExtractLaneU = i8x16_extract_lane_u: extract(16);
    I16x8ExtractLaneS = i16x8_extract_lane_s: extract(8);
    I16x8ExtractLaneU = i16x8_extract_lane_u: extract(8);
    I32x4ExtractLane = i32x4_extract_lane: extract(4);
    I64x2ExtractLane = i64x2_extract_lane: extract(2);
    F32x4ExtractLane = f32x4_extract_lane: extract(4);
    F64x2ExtractLane = f64x2_extract_lane: extract(2);
    I8x16ReplaceLane = i8x16_replace_lane: replace(16);
    I16x8ReplaceLane = i16x8_replace_lane: replace(8);
    I32x4ReplaceLane = i32x4_replace_lane: replace(4);
    I64x2ReplaceLane = i64x2_replace_lane: replace(2);
    F32x4ReplaceLane = f32x4_replace_lane: replace(4);
    F64x2ReplaceLane = f64x2_replace_lane: replace(2);
    I8x16Eq = i8x16_eq: run2;
    I8x16Ne = i8x16_ne: run2;
    I8x16LtS = i8x16_lt_s: run2;
    I8x16LtU = i8x16_lt_u: run2;
    I8x16GtS = i8x16_gt_s: run2;
    I8x16GtU = i8x16_gt_u: run2;
    I8x16LeS = i8x16_le_s: run2;
    I8x16LeU = i8x16_le_u: run2;
    I8x16GeS = i8x16_ge_s: run2;
    I8x16GeU = i8x16_ge_u: run2;
    I16x8Eq = i16x8_eq: run2;
    I16x8Ne = i16x8_ne: run2;
    I16x8LtS = i16x8_lt_s: run2;
    I16x8LtU = i16x8_lt_u: run2;
    I16x8GtS = i16x8_gt_s: run2;
    I16x8GtU = i16x8_gt_u: run2;
    I16x8LeS = i16x8_le_s: run2;
    I16x8LeU = i16x8_le_u: run2;
    I16x8GeS = i16x8_ge_s: run2;
    I16x8GeU = i16x8_ge_u: run2;
    I32x4Eq = i32x4_eq: run2;
    I32x4Ne = i32x4_ne: run2;
    I32x4LtS = i32x4_lt_s: run2;
    I32x4LtU = i32x4_lt_u: run2;
    I32x4GtS = i32x4_gt_s: run2;
    I32x4GtU = i32x4_gt_u: run2;
    I32x4LeS = i32x4_le_s: run2;
    I32x4LeU = i32x4_le_u: run2;
    I32x4GeS = i32x4_ge_s: run2;
    I32x4GeU = i32x4_ge_u: run2;
    I64x2Eq = i64x2_eq: run2;
    I64x2Ne = i64x2_ne: run2;
    I64x2LtS = i64x2_lt_s: run2;
    I64x2GtS = i64x2_gt_s: run2;
    I64x2LeS = i64x2_le_s: run2;
    I64x2GeS = i64x2_ge_s: run2;
    F32x4Eq = f32x4_eq: run2;
    F32x4Ne = f32x4_ne: run2;
    F32x4Lt = f32x4_lt: run2;
    F32x4Gt = f32x4_gt: run2;
    F32x4Le = f32x4_le: run2;
    F32x4Ge = f32x4_ge: run2;
    F64x2Eq = f64x2_eq: run2;
    F64x2Ne = f64x2_ne: run2;
    F64x2Lt = f64x2_lt: run2;
    F64x2Gt = f64x2_gt: run2;
    F64x2Le = f64x2_le: run2;
    F64x2Ge = f64x2_ge: run2;
    V128Not = v128_not: run1;
    V128And = v128_and: run2;
    V128Andnot = v128_andnot: run2;
    V128Or = v128_or: run2;
    V128Xor = v128_xor: run2;
    V128Bitselect = v128_bitselect: run3;
    V128AnyTrue = v128_any_true: run1;
    I8x16Abs = i8x16_abs: run1;
    I8x16Neg = i8x16_neg: run1;
    I8x16Popcnt = i8x16_popcnt: run1;
    I8x16AllTrue = i8x16_all_true: run1;
    I8x16Bitmask = i8x16_bitmask: run1;
    I8x16NarrowI16x8S = i8x16_narrow_i16x8_s: run2;
    I8x16NarrowI16x8U = i8x16_narrow_i16x8_u: run2;
    I8x16Shl = i8x16_shl: run2;
    I8x16ShrS = i8x16_shr_s: run2;
    I8x16ShrU = i8x16_shr_u: run2;
    I8x16Add = i8x16_add: run2;
    I8x16AddSatS = i8x16_add_sat_s: run2;
    I8x16AddSatU = i8x16_add_sat_u: run2;
    I8x16Sub = i8x16_sub: run2;
    I8x16SubSatS = i8x16_sub_sat_s: run2;
    I8x16SubSatU = i8x16_sub_sat_u: run2;
    I8x16MinS = i8x16_min_s: run2;
    I8x16MinU = i8x16_min_u: run2;
    I8x16MaxS = i8x16_max_s: run2;
    I8x16MaxU = i8x16_max_u: run2;
    I8x16AvgrU = i8x16_avgr_u: run2;
    I16x8ExtaddPairwiseI8x16S = i16x8_extadd_pairwise_i8x16_s: run1;
    I16x8ExtaddPairwiseI8x16U = i16x8_extadd_pairwise_i8x16_u: run1;
    I16x8Abs = i16x8_abs: run1;
    I16x8Neg = i16x8_neg: run1;
    I16x8Q15mulrSatS = i16x8_q15mulr_sat_s: run2;
    I16x8AllTrue = i16x8_all_true: run1;
    I16x8Bitmask = i16x8_bitmask: run1;
    I16x8NarrowI32x4S = i16x8_narrow_i32x4_s: run2;
    I16x8NarrowI32x4U = i16x8_narrow_i32x4_u: run2;
    I16x8ExtendLowI8x16S = i16x8_extend_low_i8x16_s: run1;
    I16x8ExtendHighI8x16S = i16x8_extend_high_i8x16_s: run1;
    I16x8ExtendLowI8x16U = i16x8_extend_low_i8x16_u: run1;
    I16x8ExtendHighI8x16U = i16x8_extend_high_i8x16_u: run1;
    I16x8Shl = i16x8_shl: run2;
    I16x8ShrS = i16x8_shr_s: run2;
    I16x8ShrU = i16x8_shr_u: run2;
    I16x8Add = i16x8_add: run2;
    I16x8AddSatS = i16x8_add_sat_s: run2;
    I16x8AddSatU = i16x8_add_sat_u: run2;
    I16x8Sub = i16x8_sub: run2;
    I16x8SubSatS = i16x8_sub_sat_s: run2;
    I16x8SubSatU = i16x8_sub_sat_u: run2;
    I16x8Mul = i16x8_mul: run2;
    I16x8MinS = i16x8_min_s: run2;
    I16x8MinU = i16x8_min_u: run2;
    I16x8MaxS = i16x8_max_s: run2;
    I16x8MaxU = i16x8_max_u: run2;
    I16x8AvgrU = i16x8_avgr_u: run2;
    I16x8ExtmulLowI8x16S = i16x8_extmul_low_i8x16_s: run2;
    I16x8ExtmulHighI8x16S = i16x8_extmul_high_i8x16_s: run2;
    I16x8ExtmulLowI8x16U = i16x8_extmul_low_i8x16_u: run2;
    I16x8ExtmulHighI8x16U = i16x8_extmul_high_i8x16_u: run2;
    I32x4ExtaddPairwiseI16x8S = i32x4_extadd_pairwise_i16x8_s: run1;
    I32x4ExtaddPairwiseI16x8U = i32x4_extadd_pairwise_i16x8_u: run1;
    I32x4Abs = i32x4_abs: run1;
    I32x4Neg = i32x4_neg: run1;
    I32x4AllTrue = i32x4_all_true: run1;
    I32x4Bitmask = i32x4_bitmask: run1;
    I32x4ExtendLowI16x8S = i32x4_extend_low_i16x8_s: run1;
    I32x4ExtendHighI16x8S = i32x4_extend_high_i16x8_s: run1;
    I32x4ExtendLowI16x8U = i32x4_extend_low_i16x8_u: run1;
    I32x4ExtendHighI16x8U = i32x4_extend_high_i16x8_u: run1;
    I32x4Shl = i32x4_shl: run2;
    I32x4ShrS = i32x4_shr_s: run2;
    I32x4ShrU = i32x4_shr_u: run2;
    I32x4Add = i32x4_add: run2;
    I32x4Sub = i32x4_sub: run2;
    I32x4Mul = i32x4_mul: run2;
    I32x4MinS = i32x4_min_s: run2;
    I32x4MinU = i32x4_min_u: run2;
    I32x4MaxS = i32x4_max_s: run2;
    I32x4MaxU = i32x4_max_u: run2;
    I32x4DotI16x8S = i32x4_dot_i16x8_s: run2;
    I32x4ExtmulLowI16x8S = i32x4_extmul_low_i16x8_s: run2;
    I32x4ExtmulHighI16x8S = i32x4_extmul_high_i16x8_s: run2;
    I32x4ExtmulLowI16x8U = i32x4_extmul_low_i16x8_u: run2;
    I32x4ExtmulHighI16x8U = i32x4_extmul_high_i16x8_u: run2;
    I64x2Abs = i64x2_abs: run1;
    I64x2Neg = i64x2_neg: run1;
    I64x2AllTrue = i64x2_all_true: run1;
    I64x2Bitmask = i64x2_bitmask: run1;
    I64x2ExtendLowI32x4S = i64x2_extend_low_i32x4_s: run1;
    I64x2ExtendHighI32x4S = i64x2_extend_high_i32x4_s: run1;
    I64x2ExtendLowI32x4U = i64x2_extend_low_i32x4_u: run1;
    I64x2ExtendHighI32x4U = i64x2_extend_high_i32x4_u: run1;
    I64x2Shl = i64x2_shl: run2;
    I64x2ShrS = i64x2_shr_s: run2;
    I64x2ShrU = i64x2_shr_u: run2;
    I64x2Add = i64x2_add: run2;
    I64x2Sub = i64x2_sub: run2;
    I64x2Mul = i64x2_mul: run2;
    I64x2ExtmulLowI32x4S = i64x2_extmul_low_i32x4_s: run2;
    I64x2ExtmulHighI32x4S = i64x2_extmul_high_i32x4_s: run2;
    I64x2ExtmulLowI32x4U = i64x2_extmul_low_i32x4_u: run2;
    I64x2ExtmulHighI32x4U = i64x2_extmul_high_i32x4_u: run2;
    F32x4Ceil = f32x4_ceil: run1;
    F32x4Floor = f32x4_floor: run1;
    F32x4Trunc = f32x4_trunc: run1;
    F32x4Nearest = f32x4_nearest: run1;
    F32x4Abs = f32x4_abs: run1;
    F32x4Neg = f32x4_neg: run1;
    F32x4Sqrt = f32x4_sqrt: run1;
    F32x4Add = f32x4_add: run2;
    F32x4Sub = f32x4_sub: run2;
    F32x4Mul = f32x4_mul: run2;
    F32x4Div = f32x4_div: run2;
    F32x4Min = f32x4_min: run2;
    F32x4Max = f32x4_max: run2;
    F32x4Pmin = f32x4_pmin: run2;
    F32x4Pmax = f32x4_pmax: run2;
    F64x2Ceil = f64x2_ceil: run1;
    F64x2Floor = f64x2_floor: run1;
    F64x2Trunc = f64x2_trunc: run1;
    F64x2Nearest = f64x2_nearest: run1;
    F64x2Abs = f64x2_abs: run1;
    F64x2Neg = f64x2_neg: run1;
    F64x2Sqrt = f64x2_sqrt: run1;
    F64x2Add = f64x2_add: run2;
    F64x2Sub = f64x2_sub: run2;
    F64x2Mul = f64x2_mul: run2;
    F64x2Div = f64x2_div: run2;
    F64x2Min = f64x2_min: run2;
    F64x2Max = f64x2_max: run2;
    F64x2Pmin = f64x2_pmin: run2;
    F64x2Pmax = f64x2_pmax: run2;
    I32x4TruncSatF32x4S = i32x4_trunc_sat_f32x4_s: run1;
    I32x4TruncSatF32x4U = i32x4_trunc_sat_f32x4_u: run1;
    F32x4ConvertI32x4S = f32x4_convert_i32x4_s: run1;
    F32x4ConvertI32x4U = f32x4_convert_i32x4_u: run1;
    I32x4TruncSatF64x2SZero = i32x4_trunc_sat_f64x2_s_zero: run1;
    I32x4TruncSatF64x2UZero = i32x4_trunc_sat_f64x2_u_zero: run1;
    F64x2ConvertLowI32x4S = f64x2_convert_low_i32x4_s: run1;
    F64x2ConvertLowI32x4U = f64x2_convert_low_i32x4_u: run1;
    F32x4DemoteF64x2Zero = f32x4_demote_f64x2_zero: run1;
    F64x2PromoteLowF32x4 = f64x2_promote_low_f32x4: run1;
    MapF32 = map_f32: elements;
    MapF64 = map_f64: elements;
    ZipF32 = zip_f32: pairs;
    ZipF64 = zip_f64: pairs;
    ReduceF32 = reduce_f32: fold;
    ReduceF64 = reduce_f64: fold;
    GatherU32 = gather_u32: gather;
    GatherSumU32 = gather_sum_u32: summed;
}

/// The engine of one extension record: the function it runs, the registers
/// of its parameters and the registers of the values it returns.
#[derive(Clone, Debug)]
pub(crate) struct Engine {
    pub(crate) function: Function,
    pub(crate) parameters: Vec<Register>,
    pub(crate) results: Vec<Register>,
}

/// One element an extension function reads or writes in linear memory,
/// little-endian.
trait Element: FromBytes + IntoBytes + Immutable + Copy {}

impl<T: FromBytes + IntoBytes + Immutable + Copy> Element for T {}

/// One call of an extension function over linear memory. A value the
/// function takes or answers by value holds its parameter or its answer, an
/// array lies at the address its parameter holds, a slice spans the address
/// and the count of elements of two parameters, and an array the function
/// answers lands at the address of parameter 0.
struct Call<'a> {
    /// Linear memory.
    linear: &'a mut [u8],
    /// The type and the bits of each parameter.
    words: &'a [(Type, u64)],
    /// The bits of each value the call answers.
    answer: [Option<u64>; 2],
}

impl Call<'_> {
    /// Answers `f` of the value of its first parameter.
    fn run1<A: Passed, R: Answered>(
        &mut self,
        f: extern "polyasm" fn(A) -> R,
    ) -> Result<()> {
        let k = R::FIRST;
        f(A::take(self, k)?).give(self)
    }

    /// Answers `f` of the values of its first two parameters.
    fn run2<A: Passed, B: Passed, R: Answered>(
        &mut self,
        f: extern "polyasm" fn(A, B) -> R,
    ) -> Result<()> {
        let k = R::FIRST;
        f(A::take(self, k)?, B::take(self, k + 1)?).give(self)
    }

    /// Answers `f` of the values of its first three parameters.
    fn run3<A: Passed, B: Passed, C: Passed, R: Answered>(
        &mut self,
        f: extern "polyasm" fn(A, B, C) -> R,
    ) -> Result<()> {
        let k = R::FIRST;
        let (a, b) = (A::take(self, k)?, B::take(self, k + 1)?);
        f(a, b, C::take(self, k + 2)?).give(self)
    }

    /// Answers `f` of a vector and the lane its second parameter names, or
    /// traps where the lane reaches past `lanes`.
    fn extract<A: Passed, R: Answered>(
        &mut self,
        lanes: u64,
        f: extern "polyasm" fn(A, usize) -> R,
    ) -> Result<()> {
        self.lane(R::FIRST + 1, lanes)?;
        self.run2(f)
    }

    /// Answers `f` of a vector, the lane its second parameter names and a
    /// value, or traps where the lane reaches past `lanes`.
    fn replace<A: Passed, C: Passed, R: Answered>(
        &mut self,
        lanes: u64,
        f: extern "polyasm" fn(A, usize, C) -> R,
    ) -> Result<()> {
        self.lane(R::FIRST + 1, lanes)?;
        self.run3(f)
    }

    /// Answers `f` of two vectors and the lanes of both its third parameter
    /// names, or traps where a lane reaches past the lanes of both.
    fn shuffle<A: Passed, R: Answered>(
        &mut self,
        f: extern "polyasm" fn(A, A, U8x16) -> R,
    ) -> Result<()> {
        let lanes: U8x16 = self.array(R::FIRST + 2)?;
        if lanes.iter().any(|&lane| lane >= LANES) {
            bail!(Interrupted, "a shuffle names a lane past {LANES} lanes")
        }
        self.run3(f)
    }

    /// Writes into the slice of parameter 1 `f` of the operation of
    /// parameter 0 and the slice of parameter 3.
    fn elements<T: Element>(
        &mut self,
        f: extern "polyasm" fn(vector::Unary, &mut [T], &[T]),
    ) -> Result<()> {
        let operation = Passed::take(self, 0)?;
        let (mut to, from) = (self.slice(1)?, self.slice(3)?);
        f(operation, &mut to, &from);
        self.write(1, &to)
    }

    /// Writes into the slice of parameter 1 `f` of the operation of
    /// parameter 0 and the slices of parameters 3 and 5.
    fn pairs<T: Element>(
        &mut self,
        f: extern "polyasm" fn(vector::Binary, &mut [T], &[T], &[T]),
    ) -> Result<()> {
        let operation = Passed::take(self, 0)?;
        let (mut to, a, b) = (self.slice(1)?, self.slice(3)?, self.slice(5)?);
        f(operation, &mut to, &a, &b);
        self.write(1, &to)
    }

    /// Answers `f` of the operation of parameter 0, the value of parameter 1
    /// and the slice of parameter 2.
    fn fold<T: Element + Passed + Answered>(
        &mut self,
        f: extern "polyasm" fn(vector::Binary, T, &[T]) -> T,
    ) -> Result<()> {
        let operation = Passed::take(self, 0)?;
        f(operation, T::take(self, 1)?, &self.slice(2)?).give(self)
    }

    /// Writes into the slice of parameter 0 `f` of the slices of parameters
    /// 2 and 4, or traps where an index of parameter 4 passes the slice of
    /// parameter 2.
    fn gather<T: Element>(
        &mut self,
        f: extern "polyasm" fn(&mut [T], &[T], &[u32]),
    ) -> Result<()> {
        let (mut to, from) = (self.slice(0)?, self.slice(2)?);
        let indices: Vec<u32> = self.slice(4)?;
        let count = from.len().to_u64();
        let past = indices.iter().find(|&&it| u64::from(it) >= count);
        if let Some(&index) = past {
            bail!(Interrupted, "index {index} passes the {count} elements")
        }
        f(&mut to, &from, &indices);
        self.write(0, &to)
    }

    /// Answers `f` of the value of parameter 0 and the slices of parameters
    /// 1 and 3, or traps where an index of parameter 3 passes the slice of
    /// parameter 1.
    fn summed(
        &mut self,
        f: extern "polyasm" fn(u32, &[u32], &[u32]) -> u32,
    ) -> Result<()> {
        let (from, indices): (Vec<u32>, Vec<u32>) =
            (self.slice(1)?, self.slice(3)?);
        let count = from.len().to_u64();
        let past = indices.iter().find(|&&it| u64::from(it) >= count);
        if let Some(&index) = past {
            bail!(Interrupted, "index {index} passes the {count} elements")
        }
        f(Passed::take(self, 0)?, &from, &indices).give(self)
    }

    /// Answers `f` of the value of parameter 0 and the bytes of parameters 1
    /// and 2.
    fn crc(&mut self, f: extern "polyasm" fn(u32, &[u8]) -> u32) -> Result<()> {
        f(Passed::take(self, 0)?, self.bytes(1)?).give(self)
    }

    /// Writes into the slice of parameter 0 `f` of the slice of parameter 2.
    fn softmax<T: Element>(
        &mut self,
        f: extern "polyasm" fn(&mut [T], &[T]),
    ) -> Result<()> {
        let (mut to, from) = (self.slice(0)?, self.slice(2)?);
        f(&mut to, &from);
        self.write(0, &to)
    }

    /// Writes into the slice of parameter 0 `f` of the slices of parameters
    /// 2 and 4.
    fn powers<T: Element>(
        &mut self,
        f: extern "polyasm" fn(&mut [T], &[T], &[T]),
    ) -> Result<()> {
        let (mut to, a, b) = (self.slice(0)?, self.slice(2)?, self.slice(4)?);
        f(&mut to, &a, &b);
        self.write(0, &to)
    }

    /// Answers `f` of the slices of parameters 0 and 2.
    fn dot<T: Element>(
        &mut self,
        f: extern "polyasm" fn(&[T], &[T]) -> T,
    ) -> Result<()> {
        let answer = f(&self.slice(0)?, &self.slice(2)?);
        self.answer(answer);
        Ok(())
    }

    /// Writes into the slice of parameter 3 `f` of the value of parameter 0,
    /// the slice of parameter 1 and the slice of parameter 3.
    fn axpy<T: Element>(
        &mut self,
        f: extern "polyasm" fn(T, &[T], &mut [T]),
    ) -> Result<()> {
        let (alpha, x, mut y) =
            (self.value(0)?, self.slice(1)?, self.slice(3)?);
        f(alpha, &x, &mut y);
        self.write(3, &y)
    }

    /// Writes into the slice of parameter 5 `f` of the shape at parameter 0
    /// and the slices of parameters 1 and 3, or traps where the cells, the
    /// rows or the columns the shape names reach past their slices.
    fn gemm<T: Element>(
        &mut self,
        f: extern "polyasm" fn(Shape, &[T], &[T], &mut [T]),
    ) -> Result<()> {
        let (shape, a, b) = (self.shape(0)?, self.slice(1)?, self.slice(3)?);
        let mut c = self.slice(5)?;
        let Shape {
            rows,
            columns,
            depth,
            strides: [across, down, to],
        } = shape;
        let cells = rows > 0 && columns > 0;
        let sums = cells && depth > 0;
        let reaches = [
            (cells, rows, to, columns, c.len()),
            (sums, rows, across, depth, a.len()),
            (sums, depth, down, columns, b.len()),
        ];
        let inside = reaches.iter().all(|&(used, lines, stride, width, n)| {
            let last = (lines.wrapping_sub(1).checked_mul(stride))
                .and_then(|first| first.checked_add(width.wrapping_sub(1)));
            !used || last.is_some_and(|last| last < n)
        });
        if !inside {
            bail!(Interrupted, "the product reaches past its matrices")
        }
        f(shape, &a, &b, &mut c);
        self.write(5, &c)
    }

    /// Answers `f` of the slice of parameter 0.
    fn sum<T: Element>(
        &mut self,
        f: extern "polyasm" fn(&[T]) -> T,
    ) -> Result<()> {
        let answer = f(&self.slice(0)?);
        self.answer(answer);
        Ok(())
    }

    /// Runs the function of the memory set `name` names: a copy, a fill or a
    /// comparison over the regions of the addresses of parameters 0 and 1
    /// and the count of bytes of parameter 2, or a search of the haystack of
    /// parameters 0 and 1 for the bytes of parameters 2 to 4 or the needle of
    /// parameters 2 and 3, which answers the tag and the offset of its
    /// `Option`.
    fn memory(&mut self, name: memory::Name) -> Result<()> {
        let [a, b, c] = [2, 3, 4].map(|k| self.byte(k));
        let found = match name {
            memory::Name::Copy | memory::Name::CopyWithin => {
                let (to, from) = (self.span(0, 2)?, self.span(1, 2)?);
                self.linear.copy_within(from, to.start);
                return Ok(());
            }
            memory::Name::Fill => {
                let (to, value) = (self.span(0, 2)?, self.byte(1));
                self.linear[to].fill(value);
                return Ok(());
            }
            memory::Name::Compare => {
                let (a, b) = (self.span(0, 2)?, self.span(1, 2)?);
                let answer = self::compare(&self.linear[a], &self.linear[b]);
                self.answer(answer);
                return Ok(());
            }
            memory::Name::Find => ::memchr::memchr(a, self.bytes(0)?),
            memory::Name::FindLast => ::memchr::memrchr(a, self.bytes(0)?),
            memory::Name::FindTwo => ::memchr::memchr2(a, b, self.bytes(0)?),
            memory::Name::FindLastTwo => {
                ::memchr::memrchr2(a, b, self.bytes(0)?)
            }
            memory::Name::FindThree => {
                ::memchr::memchr3(a, b, c, self.bytes(0)?)
            }
            memory::Name::FindLastThree => {
                ::memchr::memrchr3(a, b, c, self.bytes(0)?)
            }
            memory::Name::FindSubstring => {
                ::memchr::memmem::find(self.bytes(0)?, self.bytes(2)?)
            }
        };
        let tag = u64::from(found.is_some());
        let offset = found.unwrap_or_default().to_u64();
        self.answer = [Some(tag), Some(offset)];
        Ok(())
    }

    /// Runs the operator row of the descriptor at the address of parameter
    /// 0 with the reference body the host compiles, each operand at its
    /// place in linear memory, and answers the status word of the row, or
    /// traps where the descriptor or an element of an operand lies past the
    /// end of linear memory.
    fn operator(&mut self) -> Result<()> {
        let [head] = self.array::<[u64; 1]>(0)?;
        let [_, _, operands, attributes, ..] = head.to_le_bytes();
        let operands = usize::from(operands);
        let count = 1 + operands * OPERAND_WORDS + usize::from(attributes);
        if operands > OPERANDS || usize::from(attributes) > ATTRIBUTES {
            self.answer(status::MALFORMED);
            return Ok(());
        }
        let mut words = [0_u64; DESCRIPTOR];
        let bytes = words[..count].as_mut_bytes();
        let start = engine::span(self.linear, self.word(0)?, 1, bytes.len())?;
        bytes.copy_from_slice(&self.linear[start..start + bytes.len()]);
        let mut bases = [ptr::null_mut(); OPERANDS];
        for (slot, base) in bases.iter_mut().enumerate().take(operands) {
            let record = &words[1 + slot * OPERAND_WORDS..][..OPERAND_WORDS];
            if let Some(at) = self::operand(self.linear.len(), record)? {
                *base = self.linear.as_mut_ptr().wrapping_add(at);
            }
        }
        // SAFETY: each base points at the element (0, .., 0) of its operand
        // in linear memory, which holds every element the operand names.
        let answer = unsafe {
            self::ternary(&words[..count], &bases)
                .unwrap_or_else(|| kernel::execute(&words[..count], &bases))
        };
        self.answer(answer);
        Ok(())
    }

    /// Answers the region of linear memory from the address of parameter
    /// `at` on over the count of bytes of parameter `count`, or traps where
    /// it passes the end of linear memory.
    fn span(&self, at: usize, count: usize) -> Result<Range<usize>> {
        let count = self.word(count)?;
        let start = engine::span(self.linear, self.word(at)?, count, 1)?;
        Ok(start..start + count.to_usize())
    }

    /// Answers the bytes of the address and the count of parameters `k` and
    /// `k + 1`.
    fn bytes(&self, k: usize) -> Result<&[u8]> {
        Ok(&self.linear[self.span(k, k + 1)?])
    }

    /// Answers the byte the low bits of parameter `k` hold, zero past the
    /// parameters of the record.
    fn byte(&self, k: usize) -> u8 {
        let word = self.words.get(k).map_or(0, |&(_, bits)| bits);
        word.to_le_bytes()[0]
    }

    /// Answers the bits of parameter `k`.
    fn word(&self, k: usize) -> Result<u64> {
        let Some(&(_, bits)) = self.words.get(k) else {
            bail!(InvalidData, "parameter {k} lies past the record")
        };
        Ok(bits)
    }

    /// Answers the value the low bytes of parameter `k` hold.
    fn value<T: Element>(&self, k: usize) -> Result<T> {
        let bits = self.word(k)?.to_le_bytes();
        let value = T::read_from_prefix(&bits).map(|(value, _)| value);
        value.map_err(|_| error!(InvalidData, "parameter {k} spans 8 bytes"))
    }

    /// Answers a copy of the `count` elements at `at`.
    fn read<T: Element>(&self, at: u64, count: u64) -> Result<Vec<T>> {
        let start = engine::span(self.linear, at, count, size_of::<T>())?;
        let mut values = vec![T::new_zeroed(); count.to_usize()];
        let bytes = values.as_mut_bytes();
        bytes.copy_from_slice(&self.linear[start..start + bytes.len()]);
        Ok(values)
    }

    /// Answers a copy of the slice of the address and the count of
    /// parameters `k` and `k + 1`.
    fn slice<T: Element>(&self, k: usize) -> Result<Vec<T>> {
        self.read(self.word(k)?, self.word(k + 1)?)
    }

    /// Answers a copy of the array at the address of parameter `k`.
    fn array<T: Element>(&self, k: usize) -> Result<T> {
        let start =
            engine::span(self.linear, self.word(k)?, 1, size_of::<T>())?;
        let value = T::read_from_prefix(&self.linear[start..]);
        value.map(|(value, _)| value).map_err(|_| {
            error!(InvalidData, "an array passes the end of memory")
        })
    }

    /// Traps where the lane parameter `k` names reaches past `lanes`.
    fn lane(&self, k: usize, lanes: u64) -> Result<()> {
        let lane = self.word(k)?;
        if lane >= lanes {
            bail!(
                Interrupted,
                "lane {lane} passes the {lanes} lanes of a vector"
            )
        }
        Ok(())
    }

    /// Answers the shape at the address of parameter `k`, each extent and
    /// each stride one word of the type of the parameter.
    fn shape(&self, k: usize) -> Result<Shape> {
        let words = match self.words.get(k) {
            Some(&(Type::I64, _)) => self.array::<[u64; 6]>(k)?,
            _ => self.array::<[u32; 6]>(k)?.map(u64::from),
        };
        let [rows, columns, depth, across, down, to] =
            words.map(|word| word.to_usize());
        Ok(Shape {
            rows,
            columns,
            depth,
            strides: [across, down, to],
        })
    }

    /// Writes `values` over the slice of the address and the count of
    /// parameters `k` and `k + 1`.
    fn write<T: Element>(&mut self, k: usize, values: &[T]) -> Result<()> {
        let (at, count) = (self.word(k)?, values.len().to_u64());
        let start = engine::span(self.linear, at, count, size_of::<T>())?;
        let bytes = values.as_bytes();
        self.linear[start..start + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    /// Writes `value` at the address of parameter `k`.
    fn put<T: Element>(&mut self, k: usize, value: &T) -> Result<()> {
        self.write(k, ::core::slice::from_ref(value))
    }

    /// Answers `value` in the low bytes of one word.
    fn answer<T: IntoBytes + Immutable>(&mut self, value: T) {
        let mut word = 0_u64;
        let bytes = value.as_bytes();
        word.as_mut_bytes()[..bytes.len()].copy_from_slice(bytes);
        self.answer = [Some(word), None];
    }
}

/// Answers the offset in linear memory of the element (0, .., 0) of the
/// operand of `record`, nothing where the row leaves the operand absent or
/// reads it as malformed, or traps where an element the operand names lies
/// outside the `bytes` of linear memory. Each encoding spans a power of two
/// of elements per block, so a shift divides by it.
fn operand(bytes: usize, record: &[u64]) -> Result<Option<usize>> {
    let rank = record[2].to_usize();
    if record[15] == role::ABSENT || rank > RANK {
        return Ok(None);
    }
    let (size, per) = op::element(record[1] & 0xff);
    let (size, shift) = (i128::from(size.to_u64()), per.trailing_zeros());
    let (mut low, mut high) = (0_i128, 0_i128);
    for axis in 0..rank {
        let extent = i128::from(record[3 + axis]);
        if extent == 0 {
            return Ok(Some(0));
        }
        let stride = i128::from(record[9 + axis].cast_signed());
        let step = (extent - 1).saturating_mul(stride);
        low = low.saturating_add(step.min(0));
        high = high.saturating_add(step.max(0));
    }
    let at = i128::from(record[0]);
    let first = low.saturating_mul(size) >> shift;
    let last = high.saturating_add(1).saturating_mul(size);
    let last = last.saturating_add((1 << shift) - 1);
    let reach = [first, last >> shift].map(|it| at.saturating_add(it));
    if reach[0] < 0 || reach[1] > i128::from(bytes.to_u64()) {
        bail!(Interrupted, "an operand at {at} passes the end of memory")
    }
    Ok(Some(record[0].to_usize()))
}

/// Answers the status of a `MapTernary` row whose four operands hold
/// elements of one plain encoding, binary32 or binary64, each over the
/// extents of the output or one element along an axis: the operator of
/// `ternary_scalar` per element in row-major order, each element read and
/// written straight at its strides; nothing for every other row, which the
/// reference body answers.
///
/// # Safety
///
/// Each base points at the element (0, .., 0) of its operand in memory that
/// holds every element the operand names.
unsafe fn ternary(words: &[u64], bases: &[*mut u8; OPERANDS]) -> Option<u64> {
    if words.len() < 2 + 5 * OPERAND_WORDS {
        return None;
    }
    let operand = |k: usize| &words[1 + k * OPERAND_WORDS..][..OPERAND_WORDS];
    let (head, y) = (words[0], operand(3));
    let (code, rank) = (y[1], y[2].to_usize());
    let tag = u16::try_from(head & 0xffff).ok()?;
    let plain = [code::F32, code::F64].contains(&code);
    if tag != row::MAP_TERNARY || head >> 16 & 0xff != 5 || !plain {
        return None;
    }
    let mut steps = [[0_isize; RANK]; 4];
    for (k, step) in steps.iter_mut().enumerate() {
        let it = operand(k);
        if it[1] != code || it[2] != y[2] || it[15] == role::ABSENT {
            return None;
        }
        for axis in 0..rank {
            let extent = it[3 + axis];
            if extent != y[3 + axis] && extent != 1 {
                return None;
            }
            let stride = isize::try_from(it[9 + axis].cast_signed()).ok()?;
            step[axis] = if extent == 1 { 0 } else { stride };
        }
    }
    let attributes = &words[1 + 5 * OPERAND_WORDS..];
    let (op, wide) = (attributes[0], code == code::F64);
    let value = match attributes[1] {
        0 => 1.0,
        bits => self::narrow(f64::from_bits(bits), wide),
    };
    kernel::ternary_scalar(op, 0.0, 0.0, 0.0, value, wide)?;
    let extents = &y[3..3 + rank];
    if extents.contains(&0) {
        return Some(status::DONE);
    }
    let (outer, inner) = (rank.saturating_sub(1), rank.checked_sub(1));
    let width = inner.map_or(1, |axis| extents[axis].to_usize());
    let mut index = [0_usize; RANK];
    loop {
        let at = steps.map(|step| {
            let each = index.iter().zip(step).take(outer);
            each.map(|(&i, s)| i.cast_signed() * s).sum::<isize>()
        });
        let step = steps.map(|step| inner.map_or(0, |axis| step[axis]));
        let [mut a, mut b, mut c, mut y] = at;
        for _ in 0..width {
            // SAFETY: each element lies in its operand, forwarded from the
            // caller.
            unsafe {
                let first = self::get(bases[0], a, wide);
                let second = self::get(bases[1], b, wide);
                let third = self::get(bases[2], c, wide);
                let answer = kernel::ternary_scalar(
                    op, first, second, third, value, wide,
                )?;
                self::put(bases[3], y, answer, wide);
            }
            [a, b, c, y] = [a + step[0], b + step[1], c + step[2], y + step[3]];
        }
        let mut axis = outer;
        loop {
            let Some(next) = axis.checked_sub(1) else {
                return Some(status::DONE);
            };
            index[next] += 1;
            if index[next] < extents[next].to_usize() {
                break;
            }
            (index[next], axis) = (0, next);
        }
    }
}

/// Answers the element at `at` of `base`, binary64 where `wide` holds and
/// binary32 otherwise, as binary64.
///
/// # Safety
///
/// The element lies in memory the caller holds.
#[inline(always)]
unsafe fn get(base: *mut u8, at: isize, wide: bool) -> f64 {
    // SAFETY: forwarded from the caller.
    unsafe {
        match wide {
            true => base.cast::<f64>().offset(at).read_unaligned(),
            false => f64::from(base.cast::<f32>().offset(at).read_unaligned()),
        }
    }
}

/// Writes `value` as the element at `at` of `base`, binary64 where `wide`
/// holds and binary32 to nearest with ties to even otherwise.
///
/// # Safety
///
/// The element lies in memory the caller holds for writing.
#[expect(
    clippy::as_conversions,
    reason = "`as` rounds to the nearest binary32 with ties to even"
)]
#[inline(always)]
unsafe fn put(base: *mut u8, at: isize, value: f64, wide: bool) {
    // SAFETY: forwarded from the caller.
    unsafe {
        match wide {
            true => base.cast::<f64>().offset(at).write_unaligned(value),
            false => {
                base.cast::<f32>().offset(at).write_unaligned(value as f32)
            }
        }
    }
}

/// Answers `value` rounded to binary32 where `wide` is unset.
#[expect(
    clippy::as_conversions,
    reason = "`as` rounds to the nearest binary32 with ties to even"
)]
fn narrow(value: f64, wide: bool) -> f64 {
    match wide {
        true => value,
        false => f64::from(value as f32),
    }
}

/// Answers zero where `a` and `b` hold the same bytes, and otherwise the
/// first byte of `a` that differs less the byte of `b` at its place, over
/// runs of 32 bytes the host compares as vectors.
fn compare(a: &[u8], b: &[u8]) -> i32 {
    let runs = a.as_chunks::<32>().0.iter().zip(b.as_chunks::<32>().0);
    let same = 32 * runs.take_while(|(x, y)| x == y).count();
    let mut pairs = a[same..].iter().zip(&b[same..]);
    let differ = pairs.find(|(x, y)| x != y);
    differ.map_or(0, |(&x, &y)| i32::from(x) - i32::from(y))
}

/// One value an extension function takes: a scalar its parameter holds, or
/// an array at the address its parameter holds.
trait Passed: Sized {
    /// Answers the value parameter `k` of `call` passes.
    fn take(call: &Call<'_>, k: usize) -> Result<Self>;
}

/// One value an extension function answers: a scalar the record returns, or
/// an array at the address of parameter 0.
trait Answered: Sized {
    /// The parameter of the first value the function takes.
    const FIRST: usize = 0;

    /// Writes the value as the answer of `call`.
    fn give(self, call: &mut Call<'_>) -> Result<()>;
}

/// Implements [`Passed`] and [`Answered`] for each scalar, which its
/// parameter and its answer hold in their low bytes.
macro_rules! scalars {
    ($($ty:ty),+) => {$(
        impl Passed for $ty {
            fn take(call: &Call<'_>, k: usize) -> Result<Self> {
                call.value(k)
            }
        }

        impl Answered for $ty {
            fn give(self, call: &mut Call<'_>) -> Result<()> {
                call.answer(self);
                Ok(())
            }
        }
    )+};
}

scalars!(i8, i16, i32, i64, u8, u32, u64, usize, f32, f64);

impl<T: Element, const N: usize> Passed for [T; N] {
    fn take(call: &Call<'_>, k: usize) -> Result<Self> {
        call.array(k)
    }
}

impl<T: Element, const N: usize> Answered for [T; N] {
    const FIRST: usize = 1;

    fn give(self, call: &mut Call<'_>) -> Result<()> {
        call.put(0, &self)
    }
}

impl Answered for bool {
    fn give(self, call: &mut Call<'_>) -> Result<()> {
        call.answer(self);
        Ok(())
    }
}

impl Answered for () {
    fn give(self, _call: &mut Call<'_>) -> Result<()> {
        Ok(())
    }
}

/// The operation of a map, by the bits of its parameter.
impl Passed for vector::Unary {
    fn take(call: &Call<'_>, k: usize) -> Result<Self> {
        let operation = UNARY.get(usize::from(call.value::<u8>(k)?)).copied();
        operation
            .ok_or_else(|| error!(InvalidData, "parameter {k} names zero maps"))
    }
}

/// The operation of a zip or a reduce, by the bits of its parameter.
impl Passed for vector::Binary {
    fn take(call: &Call<'_>, k: usize) -> Result<Self> {
        let operation = BINARY.get(usize::from(call.value::<u8>(k)?)).copied();
        operation
            .ok_or_else(|| error!(InvalidData, "parameter {k} names zero zips"))
    }
}
