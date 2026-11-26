//! The engines of the extension functions the host machine accelerates: the
//! fused product and sum and the scale of the math set, the AES rounds of the
//! cipher set and the lane functions of the vector set run as the host
//! processor spells them, over the values their records take and copies of
//! the regions of linear memory they name, and the fetch of the memory set
//! returns at once.
//! A region past the end of linear memory and a lane past the lanes of its
//! vector trap before the function runs.

use ::alloc::{vec, vec::Vec};
use ::core::mem::size_of;

use ::polyasm_plugin_cipher as cipher;
use ::polyasm_plugin_math as math;
use ::polyasm_plugin_memory as memory;
use ::polyasm_plugin_vector::{self as vector, U8x16, U32x16};
use ::polytime_core::{
    Result,
    ir::{Extension, Record, Register, Type},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{ShortPrimitive, U64Primitive},
};
use ::zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::{consts::LANES, engine};

/// One extension function the host machine accelerates, by its set.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Function {
    /// A function of the math set.
    Math(math::Name),
    /// A function of the cipher set.
    Cipher(cipher::Name),
    /// A function of the vector set.
    Vector(vector::Name),
    /// The fetch of the memory set.
    Fetch,
}

impl Function {
    /// Answers the function `extension` names, where the host machine
    /// accelerates its set and the function: the math set past its fused
    /// product and sum and its scale, the ChaCha rounds and the CRC-32 of the
    /// cipher set, the matrix set, the slice functions of the vector set and
    /// the copies, the fill, the comparison and the searches of the memory
    /// set run their fallbacks, joining every caller; the BF16 narrowing of
    /// one and of two vectors in turn, the exponential of sixteen lanes, the
    /// BF16 of 32 E2M1 codes and the binary32 of sixteen E4M3 codes the
    /// frontend writes as vectors of LLVM.
    pub(crate) fn of(extension: &Extension) -> Option<Self> {
        use cipher::Name::{
            ChachaDoubleRound as ChachaDouble, ChachaQuarterRound as Chacha,
            Crc32,
        };
        use math::Name::{FmaF32, FmaF64, LdexpF32, LdexpF64};
        use vector::Name::{
            GatherSumU32, GatherU32, MapF32Abs, MapF32Ceil, MapF32Floor,
            MapF32Nearest, MapF32Neg, MapF32Sqrt, MapF32Trunc, MapF64Abs,
            MapF64Ceil, MapF64Floor, MapF64Nearest, MapF64Neg, MapF64Sqrt,
            MapF64Trunc, ReduceF32AddExact, ReduceF32Copysign,
            ReduceF32DivExact, ReduceF32Max, ReduceF32Min, ReduceF32MulExact,
            ReduceF32SubExact, ReduceF64AddExact, ReduceF64Copysign,
            ReduceF64DivExact, ReduceF64Max, ReduceF64Min, ReduceF64MulExact,
            ReduceF64SubExact, ZipF32Add, ZipF32Copysign, ZipF32Div, ZipF32Max,
            ZipF32Min, ZipF32Mul, ZipF32Sub, ZipF64Add, ZipF64Copysign,
            ZipF64Div, ZipF64Max, ZipF64Min, ZipF64Mul, ZipF64Sub,
        };
        let Extension { namespace, name } = extension;
        match namespace.as_str() {
            math::consts::NAMESPACE => name
                .parse()
                .ok()
                .filter(|it| {
                    matches!(it, FmaF32 | FmaF64 | LdexpF32 | LdexpF64)
                })
                .map(Self::Math),
            cipher::consts::NAMESPACE => name
                .parse()
                .ok()
                .filter(|it| !matches!(it, Chacha | ChachaDouble | Crc32))
                .map(Self::Cipher),
            vector::consts::NAMESPACE => name
                .parse()
                .ok()
                .filter(|it| {
                    let maps = matches!(
                        it,
                        MapF32Abs
                            | MapF32Neg
                            | MapF32Sqrt
                            | MapF32Ceil
                            | MapF32Floor
                            | MapF32Trunc
                            | MapF32Nearest
                            | MapF64Abs
                            | MapF64Neg
                            | MapF64Sqrt
                            | MapF64Ceil
                            | MapF64Floor
                            | MapF64Trunc
                            | MapF64Nearest
                            | ZipF32Add
                            | ZipF32Sub
                            | ZipF32Mul
                            | ZipF32Div
                            | ZipF32Min
                            | ZipF32Max
                            | ZipF32Copysign
                            | ZipF64Add
                            | ZipF64Sub
                            | ZipF64Mul
                            | ZipF64Div
                            | ZipF64Min
                            | ZipF64Max
                            | ZipF64Copysign
                    );
                    let folds = matches!(
                        it,
                        ReduceF32AddExact
                            | ReduceF32SubExact
                            | ReduceF32MulExact
                            | ReduceF32DivExact
                            | ReduceF32Min
                            | ReduceF32Max
                            | ReduceF32Copysign
                            | ReduceF64AddExact
                            | ReduceF64SubExact
                            | ReduceF64MulExact
                            | ReduceF64DivExact
                            | ReduceF64Min
                            | ReduceF64Max
                            | ReduceF64Copysign
                    );
                    let gathers = matches!(it, GatherU32 | GatherSumU32);
                    !maps && !folds && !gathers
                })
                .map(Self::Vector),
            memory::consts::NAMESPACE => {
                let fetch = name.parse().ok() == Some(memory::Name::Fetch);
                fetch.then_some(Self::Fetch)
            }
            _ => None,
        }
    }

    /// Answers whether the parameters and the results of `record` take the
    /// shape of the function, which the record of the fetch of the memory
    /// set leaves where the LTO of an image rewrites its callers, and the
    /// record of a function of the vector set where it answers the lanes of
    /// a vector.
    pub(crate) fn fits(self, record: &Record) -> bool {
        match self {
            Self::Fetch => {
                let shape = (record.parameters.len(), record.results.len());
                memory::Name::Fetch.shape() == shape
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
            Self::Math(name) => {
                match name {
                    math::Name::FmaF32 => {
                        call.run3(
                            <f32 as math::Elementary<
                                { math::Tolerance::Exact },
                            >>::fma,
                        )
                    }
                    math::Name::FmaF64 => {
                        call.run3(
                            <f64 as math::Elementary<
                                { math::Tolerance::Exact },
                            >>::fma,
                        )
                    }
                    math::Name::LdexpF32 => {
                        call.run2(
                            <f32 as math::Elementary<
                                { math::Tolerance::Exact },
                            >>::ldexp,
                        )
                    }
                    math::Name::LdexpF64 => {
                        call.run2(
                            <f64 as math::Elementary<
                                { math::Tolerance::Exact },
                            >>::ldexp,
                        )
                    }
                    name => bail!(Unsupported, "{name:?} runs its fallback"),
                }
            }
            Self::Cipher(name) => match name {
                cipher::Name::AesEncryptRound => {
                    call.run2(<cipher::Block as cipher::Aes>::encrypt_round)
                }
                cipher::Name::AesEncryptLast => {
                    call.run2(<cipher::Block as cipher::Aes>::encrypt_last)
                }
                cipher::Name::AesDecryptRound => {
                    call.run2(<cipher::Block as cipher::Aes>::decrypt_round)
                }
                cipher::Name::AesDecryptLast => {
                    call.run2(<cipher::Block as cipher::Aes>::decrypt_last)
                }
                cipher::Name::AesInverseMixColumns => call
                    .run1(<cipher::Block as cipher::Aes>::inverse_mix_columns),
                cipher::Name::AesKeyAssist => {
                    call.run2(<cipher::Block as cipher::Aes>::key_assist)
                }
                name => bail!(Unsupported, "{name:?} runs its fallback"),
            },
            Self::Vector(name) => self::vectors(&mut call, name),
            Self::Fetch => Ok(()),
        }?;
        Ok(call.answer)
    }
}

/// Runs the function of the vector set `name` names over `call`, each name
/// with the form of its arguments: `run1` to `run3` for the arrays and the
/// scalars, `extract` and `replace` for a lane of the vector of the lanes
/// they name, `shuffle` for lanes of two vectors, `loaded` and `stored` for
/// the lanes of a slice, `lookup` for the sixteen elements of sixteen
/// indices, and `masked` and `masks` for the bits of the comparisons of the
/// bytes of slices; the slice functions run their fallbacks.
macro_rules! vector {
    ($(
        $variant:ident = $name:ident: $form:ident $(($lanes:literal))?
            as ($self:ty) $trait:ident::$method:ident;
    )+) => {
        fn vectors(call: &mut Call<'_>, name: vector::Name) -> Result<()> {
            match name {
                $(vector::Name::$variant => call.$form(
                    $($lanes,)?
                    <$self as vector::$trait<{ vector::Name::$variant }>>::$method,
                ),)+
                name => bail!(Unsupported, "{name:?} runs its fallback"),
            }
        }
    };
}

vector! {
    I8x16Shuffle = i8x16_shuffle: shuffle as (vector::I8x16) Shuffle::shuffle;
    I8x16Swizzle = i8x16_swizzle: run2 as (vector::I8x16) Swizzle::swizzle;
    I8x16Splat = i8x16_splat: run1 as (i8) Splat::splat;
    I16x8Splat = i16x8_splat: run1 as (i16) Splat::splat;
    I32x4Splat = i32x4_splat: run1 as (i32) Splat::splat;
    I64x2Splat = i64x2_splat: run1 as (i64) Splat::splat;
    F32x4Splat = f32x4_splat: run1 as (f32) Splat::splat;
    F64x2Splat = f64x2_splat: run1 as (f64) Splat::splat;
    I8x16ExtractLaneS = i8x16_extract_lane_s: extract(16) as (vector::I8x16) Extract::extract;
    I8x16ExtractLaneU = i8x16_extract_lane_u: extract(16) as (vector::U8x16) Extract::extract;
    I16x8ExtractLaneS = i16x8_extract_lane_s: extract(8) as (vector::I16x8) Extract::extract;
    I16x8ExtractLaneU = i16x8_extract_lane_u: extract(8) as (vector::U16x8) Extract::extract;
    I32x4ExtractLane = i32x4_extract_lane: extract(4) as (vector::I32x4) Extract::extract;
    I64x2ExtractLane = i64x2_extract_lane: extract(2) as (vector::I64x2) Extract::extract;
    F32x4ExtractLane = f32x4_extract_lane: extract(4) as (vector::F32x4) Extract::extract;
    F64x2ExtractLane = f64x2_extract_lane: extract(2) as (vector::F64x2) Extract::extract;
    I8x16ReplaceLane = i8x16_replace_lane: replace(16) as (vector::I8x16) Replace::replace;
    I16x8ReplaceLane = i16x8_replace_lane: replace(8) as (vector::I16x8) Replace::replace;
    I32x4ReplaceLane = i32x4_replace_lane: replace(4) as (vector::I32x4) Replace::replace;
    I64x2ReplaceLane = i64x2_replace_lane: replace(2) as (vector::I64x2) Replace::replace;
    F32x4ReplaceLane = f32x4_replace_lane: replace(4) as (vector::F32x4) Replace::replace;
    F64x2ReplaceLane = f64x2_replace_lane: replace(2) as (vector::F64x2) Replace::replace;
    I8x16Eq = i8x16_eq: run2 as (vector::I8x16) Compare::compare;
    I8x16Ne = i8x16_ne: run2 as (vector::I8x16) Compare::compare;
    I8x16LtS = i8x16_lt_s: run2 as (vector::I8x16) Compare::compare;
    I8x16LtU = i8x16_lt_u: run2 as (vector::U8x16) Compare::compare;
    I8x16GtS = i8x16_gt_s: run2 as (vector::I8x16) Compare::compare;
    I8x16GtU = i8x16_gt_u: run2 as (vector::U8x16) Compare::compare;
    I8x16LeS = i8x16_le_s: run2 as (vector::I8x16) Compare::compare;
    I8x16LeU = i8x16_le_u: run2 as (vector::U8x16) Compare::compare;
    I8x16GeS = i8x16_ge_s: run2 as (vector::I8x16) Compare::compare;
    I8x16GeU = i8x16_ge_u: run2 as (vector::U8x16) Compare::compare;
    I16x8Eq = i16x8_eq: run2 as (vector::I16x8) Compare::compare;
    I16x8Ne = i16x8_ne: run2 as (vector::I16x8) Compare::compare;
    I16x8LtS = i16x8_lt_s: run2 as (vector::I16x8) Compare::compare;
    I16x8LtU = i16x8_lt_u: run2 as (vector::U16x8) Compare::compare;
    I16x8GtS = i16x8_gt_s: run2 as (vector::I16x8) Compare::compare;
    I16x8GtU = i16x8_gt_u: run2 as (vector::U16x8) Compare::compare;
    I16x8LeS = i16x8_le_s: run2 as (vector::I16x8) Compare::compare;
    I16x8LeU = i16x8_le_u: run2 as (vector::U16x8) Compare::compare;
    I16x8GeS = i16x8_ge_s: run2 as (vector::I16x8) Compare::compare;
    I16x8GeU = i16x8_ge_u: run2 as (vector::U16x8) Compare::compare;
    I32x4Eq = i32x4_eq: run2 as (vector::I32x4) Compare::compare;
    I32x4Ne = i32x4_ne: run2 as (vector::I32x4) Compare::compare;
    I32x4LtS = i32x4_lt_s: run2 as (vector::I32x4) Compare::compare;
    I32x4LtU = i32x4_lt_u: run2 as (vector::U32x4) Compare::compare;
    I32x4GtS = i32x4_gt_s: run2 as (vector::I32x4) Compare::compare;
    I32x4GtU = i32x4_gt_u: run2 as (vector::U32x4) Compare::compare;
    I32x4LeS = i32x4_le_s: run2 as (vector::I32x4) Compare::compare;
    I32x4LeU = i32x4_le_u: run2 as (vector::U32x4) Compare::compare;
    I32x4GeS = i32x4_ge_s: run2 as (vector::I32x4) Compare::compare;
    I32x4GeU = i32x4_ge_u: run2 as (vector::U32x4) Compare::compare;
    I64x2Eq = i64x2_eq: run2 as (vector::I64x2) Compare::compare;
    I64x2Ne = i64x2_ne: run2 as (vector::I64x2) Compare::compare;
    I64x2LtS = i64x2_lt_s: run2 as (vector::I64x2) Compare::compare;
    I64x2GtS = i64x2_gt_s: run2 as (vector::I64x2) Compare::compare;
    I64x2LeS = i64x2_le_s: run2 as (vector::I64x2) Compare::compare;
    I64x2GeS = i64x2_ge_s: run2 as (vector::I64x2) Compare::compare;
    F32x4Eq = f32x4_eq: run2 as (vector::F32x4) Compare::compare;
    F32x4Ne = f32x4_ne: run2 as (vector::F32x4) Compare::compare;
    F32x4Lt = f32x4_lt: run2 as (vector::F32x4) Compare::compare;
    F32x4Gt = f32x4_gt: run2 as (vector::F32x4) Compare::compare;
    F32x4Le = f32x4_le: run2 as (vector::F32x4) Compare::compare;
    F32x4Ge = f32x4_ge: run2 as (vector::F32x4) Compare::compare;
    F64x2Eq = f64x2_eq: run2 as (vector::F64x2) Compare::compare;
    F64x2Ne = f64x2_ne: run2 as (vector::F64x2) Compare::compare;
    F64x2Lt = f64x2_lt: run2 as (vector::F64x2) Compare::compare;
    F64x2Gt = f64x2_gt: run2 as (vector::F64x2) Compare::compare;
    F64x2Le = f64x2_le: run2 as (vector::F64x2) Compare::compare;
    F64x2Ge = f64x2_ge: run2 as (vector::F64x2) Compare::compare;
    V128Not = v128_not: run1 as (vector::U64x2) Map::map;
    V128And = v128_and: run2 as (vector::U64x2) Zip::zip;
    V128Andnot = v128_andnot: run2 as (vector::U64x2) Zip::zip;
    V128Or = v128_or: run2 as (vector::U64x2) Zip::zip;
    V128Xor = v128_xor: run2 as (vector::U64x2) Zip::zip;
    V128Bitselect = v128_bitselect: run3 as (vector::U64x2) Blend::blend;
    V128AnyTrue = v128_any_true: run1 as (vector::U64x2) AnyTrue::any_true;
    I8x16Abs = i8x16_abs: run1 as (vector::I8x16) Map::map;
    I8x16Neg = i8x16_neg: run1 as (vector::I8x16) Map::map;
    I8x16Popcnt = i8x16_popcnt: run1 as (vector::U8x16) Map::map;
    I8x16AllTrue = i8x16_all_true: run1 as (vector::I8x16) AllTrue::all_true;
    I8x16Bitmask = i8x16_bitmask: run1 as (vector::I8x16) Bitmask::bitmask;
    I8x16NarrowI16x8S = i8x16_narrow_i16x8_s: run2 as (vector::I16x8) Narrow::narrow;
    I8x16NarrowI16x8U = i8x16_narrow_i16x8_u: run2 as (vector::I16x8) Narrow::narrow;
    I8x16Shl = i8x16_shl: run2 as (vector::I8x16) Shift::shift;
    I8x16ShrS = i8x16_shr_s: run2 as (vector::I8x16) Shift::shift;
    I8x16ShrU = i8x16_shr_u: run2 as (vector::U8x16) Shift::shift;
    I8x16Add = i8x16_add: run2 as (vector::I8x16) Zip::zip;
    I8x16AddSatS = i8x16_add_sat_s: run2 as (vector::I8x16) Zip::zip;
    I8x16AddSatU = i8x16_add_sat_u: run2 as (vector::U8x16) Zip::zip;
    I8x16Sub = i8x16_sub: run2 as (vector::I8x16) Zip::zip;
    I8x16SubSatS = i8x16_sub_sat_s: run2 as (vector::I8x16) Zip::zip;
    I8x16SubSatU = i8x16_sub_sat_u: run2 as (vector::U8x16) Zip::zip;
    I8x16MinS = i8x16_min_s: run2 as (vector::I8x16) Zip::zip;
    I8x16MinU = i8x16_min_u: run2 as (vector::U8x16) Zip::zip;
    I8x16MaxS = i8x16_max_s: run2 as (vector::I8x16) Zip::zip;
    I8x16MaxU = i8x16_max_u: run2 as (vector::U8x16) Zip::zip;
    I8x16AvgrU = i8x16_avgr_u: run2 as (vector::U8x16) Zip::zip;
    I16x8ExtaddPairwiseI8x16S = i16x8_extadd_pairwise_i8x16_s: run1 as (vector::I8x16) Extadd::extadd;
    I16x8ExtaddPairwiseI8x16U = i16x8_extadd_pairwise_i8x16_u: run1 as (vector::U8x16) Extadd::extadd;
    I16x8Abs = i16x8_abs: run1 as (vector::I16x8) Map::map;
    I16x8Neg = i16x8_neg: run1 as (vector::I16x8) Map::map;
    I16x8Q15mulrSatS = i16x8_q15mulr_sat_s: run2 as (vector::I16x8) Zip::zip;
    I16x8AllTrue = i16x8_all_true: run1 as (vector::I16x8) AllTrue::all_true;
    I16x8Bitmask = i16x8_bitmask: run1 as (vector::I16x8) Bitmask::bitmask;
    I16x8NarrowI32x4S = i16x8_narrow_i32x4_s: run2 as (vector::I32x4) Narrow::narrow;
    I16x8NarrowI32x4U = i16x8_narrow_i32x4_u: run2 as (vector::I32x4) Narrow::narrow;
    I16x8ExtendLowI8x16S = i16x8_extend_low_i8x16_s: run1 as (vector::I8x16) Extend::extend;
    I16x8ExtendHighI8x16S = i16x8_extend_high_i8x16_s: run1 as (vector::I8x16) Extend::extend;
    I16x8ExtendLowI8x16U = i16x8_extend_low_i8x16_u: run1 as (vector::U8x16) Extend::extend;
    I16x8ExtendHighI8x16U = i16x8_extend_high_i8x16_u: run1 as (vector::U8x16) Extend::extend;
    I16x8Shl = i16x8_shl: run2 as (vector::I16x8) Shift::shift;
    I16x8ShrS = i16x8_shr_s: run2 as (vector::I16x8) Shift::shift;
    I16x8ShrU = i16x8_shr_u: run2 as (vector::U16x8) Shift::shift;
    I16x8Add = i16x8_add: run2 as (vector::I16x8) Zip::zip;
    I16x8AddSatS = i16x8_add_sat_s: run2 as (vector::I16x8) Zip::zip;
    I16x8AddSatU = i16x8_add_sat_u: run2 as (vector::U16x8) Zip::zip;
    I16x8Sub = i16x8_sub: run2 as (vector::I16x8) Zip::zip;
    I16x8SubSatS = i16x8_sub_sat_s: run2 as (vector::I16x8) Zip::zip;
    I16x8SubSatU = i16x8_sub_sat_u: run2 as (vector::U16x8) Zip::zip;
    I16x8Mul = i16x8_mul: run2 as (vector::I16x8) Zip::zip;
    I16x8MinS = i16x8_min_s: run2 as (vector::I16x8) Zip::zip;
    I16x8MinU = i16x8_min_u: run2 as (vector::U16x8) Zip::zip;
    I16x8MaxS = i16x8_max_s: run2 as (vector::I16x8) Zip::zip;
    I16x8MaxU = i16x8_max_u: run2 as (vector::U16x8) Zip::zip;
    I16x8AvgrU = i16x8_avgr_u: run2 as (vector::U16x8) Zip::zip;
    I16x8ExtmulLowI8x16S = i16x8_extmul_low_i8x16_s: run2 as (vector::I8x16) Extmul::extmul;
    I16x8ExtmulHighI8x16S = i16x8_extmul_high_i8x16_s: run2 as (vector::I8x16) Extmul::extmul;
    I16x8ExtmulLowI8x16U = i16x8_extmul_low_i8x16_u: run2 as (vector::U8x16) Extmul::extmul;
    I16x8ExtmulHighI8x16U = i16x8_extmul_high_i8x16_u: run2 as (vector::U8x16) Extmul::extmul;
    I32x4ExtaddPairwiseI16x8S = i32x4_extadd_pairwise_i16x8_s: run1 as (vector::I16x8) Extadd::extadd;
    I32x4ExtaddPairwiseI16x8U = i32x4_extadd_pairwise_i16x8_u: run1 as (vector::U16x8) Extadd::extadd;
    I32x4Abs = i32x4_abs: run1 as (vector::I32x4) Map::map;
    I32x4Neg = i32x4_neg: run1 as (vector::I32x4) Map::map;
    I32x4AllTrue = i32x4_all_true: run1 as (vector::I32x4) AllTrue::all_true;
    I32x4Bitmask = i32x4_bitmask: run1 as (vector::I32x4) Bitmask::bitmask;
    I32x4ExtendLowI16x8S = i32x4_extend_low_i16x8_s: run1 as (vector::I16x8) Extend::extend;
    I32x4ExtendHighI16x8S = i32x4_extend_high_i16x8_s: run1 as (vector::I16x8) Extend::extend;
    I32x4ExtendLowI16x8U = i32x4_extend_low_i16x8_u: run1 as (vector::U16x8) Extend::extend;
    I32x4ExtendHighI16x8U = i32x4_extend_high_i16x8_u: run1 as (vector::U16x8) Extend::extend;
    I32x4Shl = i32x4_shl: run2 as (vector::I32x4) Shift::shift;
    I32x4ShrS = i32x4_shr_s: run2 as (vector::I32x4) Shift::shift;
    I32x4ShrU = i32x4_shr_u: run2 as (vector::U32x4) Shift::shift;
    I32x4Add = i32x4_add: run2 as (vector::I32x4) Zip::zip;
    I32x4Sub = i32x4_sub: run2 as (vector::I32x4) Zip::zip;
    I32x4Mul = i32x4_mul: run2 as (vector::I32x4) Zip::zip;
    I32x4MinS = i32x4_min_s: run2 as (vector::I32x4) Zip::zip;
    I32x4MinU = i32x4_min_u: run2 as (vector::U32x4) Zip::zip;
    I32x4MaxS = i32x4_max_s: run2 as (vector::I32x4) Zip::zip;
    I32x4MaxU = i32x4_max_u: run2 as (vector::U32x4) Zip::zip;
    I32x4DotI16x8S = i32x4_dot_i16x8_s: run2 as (vector::I16x8) Dot::dot;
    I32x4ExtmulLowI16x8S = i32x4_extmul_low_i16x8_s: run2 as (vector::I16x8) Extmul::extmul;
    I32x4ExtmulHighI16x8S = i32x4_extmul_high_i16x8_s: run2 as (vector::I16x8) Extmul::extmul;
    I32x4ExtmulLowI16x8U = i32x4_extmul_low_i16x8_u: run2 as (vector::U16x8) Extmul::extmul;
    I32x4ExtmulHighI16x8U = i32x4_extmul_high_i16x8_u: run2 as (vector::U16x8) Extmul::extmul;
    I64x2Abs = i64x2_abs: run1 as (vector::I64x2) Map::map;
    I64x2Neg = i64x2_neg: run1 as (vector::I64x2) Map::map;
    I64x2AllTrue = i64x2_all_true: run1 as (vector::I64x2) AllTrue::all_true;
    I64x2Bitmask = i64x2_bitmask: run1 as (vector::I64x2) Bitmask::bitmask;
    I64x2ExtendLowI32x4S = i64x2_extend_low_i32x4_s: run1 as (vector::I32x4) Extend::extend;
    I64x2ExtendHighI32x4S = i64x2_extend_high_i32x4_s: run1 as (vector::I32x4) Extend::extend;
    I64x2ExtendLowI32x4U = i64x2_extend_low_i32x4_u: run1 as (vector::U32x4) Extend::extend;
    I64x2ExtendHighI32x4U = i64x2_extend_high_i32x4_u: run1 as (vector::U32x4) Extend::extend;
    I64x2Shl = i64x2_shl: run2 as (vector::I64x2) Shift::shift;
    I64x2ShrS = i64x2_shr_s: run2 as (vector::I64x2) Shift::shift;
    I64x2ShrU = i64x2_shr_u: run2 as (vector::U64x2) Shift::shift;
    I64x2Add = i64x2_add: run2 as (vector::I64x2) Zip::zip;
    I64x2Sub = i64x2_sub: run2 as (vector::I64x2) Zip::zip;
    I64x2Mul = i64x2_mul: run2 as (vector::I64x2) Zip::zip;
    I64x2ExtmulLowI32x4S = i64x2_extmul_low_i32x4_s: run2 as (vector::I32x4) Extmul::extmul;
    I64x2ExtmulHighI32x4S = i64x2_extmul_high_i32x4_s: run2 as (vector::I32x4) Extmul::extmul;
    I64x2ExtmulLowI32x4U = i64x2_extmul_low_i32x4_u: run2 as (vector::U32x4) Extmul::extmul;
    I64x2ExtmulHighI32x4U = i64x2_extmul_high_i32x4_u: run2 as (vector::U32x4) Extmul::extmul;
    F32x4Ceil = f32x4_ceil: run1 as (vector::F32x4) Map::map;
    F32x4Floor = f32x4_floor: run1 as (vector::F32x4) Map::map;
    F32x4Trunc = f32x4_trunc: run1 as (vector::F32x4) Map::map;
    F32x4Nearest = f32x4_nearest: run1 as (vector::F32x4) Map::map;
    F32x4Abs = f32x4_abs: run1 as (vector::F32x4) Map::map;
    F32x4Neg = f32x4_neg: run1 as (vector::F32x4) Map::map;
    F32x4Sqrt = f32x4_sqrt: run1 as (vector::F32x4) Map::map;
    F32x4Add = f32x4_add: run2 as (vector::F32x4) Zip::zip;
    F32x4Sub = f32x4_sub: run2 as (vector::F32x4) Zip::zip;
    F32x4Mul = f32x4_mul: run2 as (vector::F32x4) Zip::zip;
    F32x4Div = f32x4_div: run2 as (vector::F32x4) Zip::zip;
    F32x4Min = f32x4_min: run2 as (vector::F32x4) Zip::zip;
    F32x4Max = f32x4_max: run2 as (vector::F32x4) Zip::zip;
    F32x4Pmin = f32x4_pmin: run2 as (vector::F32x4) Zip::zip;
    F32x4Pmax = f32x4_pmax: run2 as (vector::F32x4) Zip::zip;
    F64x2Ceil = f64x2_ceil: run1 as (vector::F64x2) Map::map;
    F64x2Floor = f64x2_floor: run1 as (vector::F64x2) Map::map;
    F64x2Trunc = f64x2_trunc: run1 as (vector::F64x2) Map::map;
    F64x2Nearest = f64x2_nearest: run1 as (vector::F64x2) Map::map;
    F64x2Abs = f64x2_abs: run1 as (vector::F64x2) Map::map;
    F64x2Neg = f64x2_neg: run1 as (vector::F64x2) Map::map;
    F64x2Sqrt = f64x2_sqrt: run1 as (vector::F64x2) Map::map;
    F64x2Add = f64x2_add: run2 as (vector::F64x2) Zip::zip;
    F64x2Sub = f64x2_sub: run2 as (vector::F64x2) Zip::zip;
    F64x2Mul = f64x2_mul: run2 as (vector::F64x2) Zip::zip;
    F32x16Add = f32x16_add: run2 as (vector::F32x16) Zip::zip;
    F32x16Mul = f32x16_mul: run2 as (vector::F32x16) Zip::zip;
    F64x8Add = f64x8_add: run2 as (vector::F64x8) Zip::zip;
    F64x8Mul = f64x8_mul: run2 as (vector::F64x8) Zip::zip;
    I32x16Add = i32x16_add: run2 as (vector::I32x16) Zip::zip;
    I32x16Mul = i32x16_mul: run2 as (vector::I32x16) Zip::zip;
    I64x8Add = i64x8_add: run2 as (vector::I64x8) Zip::zip;
    I64x8Mul = i64x8_mul: run2 as (vector::I64x8) Zip::zip;
    F32x16Fma = f32x16_fma: run3 as (vector::F32x16) Fused::fused;
    F64x8Fma = f64x8_fma: run3 as (vector::F64x8) Fused::fused;
    F32x16Sub = f32x16_sub: run2 as (vector::F32x16) Zip::zip;
    F32x16Div = f32x16_div: run2 as (vector::F32x16) Zip::zip;
    F32x16Abs = f32x16_abs: run1 as (vector::F32x16) Map::map;
    F32x16NarrowBf16 = f32x16_narrow_bf16: run1 as (vector::F32x16) Map::map;
    F32x16WidenBf16 = f32x16_widen_bf16: run1 as (vector::U16x16) Map::map;
    F32x16Exp = f32x16_exp: run1 as (vector::F32x16) Map::map;
    U16x32WidenE2m1 = u16x32_widen_e2m1: run1 as (vector::U8x16) Map::map;
    F32x16NarrowBf16Pairs = f32x16_narrow_bf16_pairs: run2 as (vector::F32x16) Narrow::narrow;
    F32x16WidenE4m3 = f32x16_widen_e4m3: run1 as (vector::U8x16) Map::map;
    F32x16RoundBf16 = f32x16_round_bf16: run1 as (vector::F32x16) Map::map;
    I32x16Evens = i32x16_evens: run2 as (vector::I32x16) Zip::zip;
    I32x16Odds = i32x16_odds: run2 as (vector::I32x16) Zip::zip;
    F32x16Lt = f32x16_lt: run2 as (vector::F32x16) Compare::compare;
    F32x16Ne = f32x16_ne: run2 as (vector::F32x16) Compare::compare;
    F32x16Bitselect = f32x16_bitselect: run3 as (vector::F32x16) Bitselect::bitselect;
    F32x16LoadPartial = f32x16_load_partial: loaded as ([f32]) Load::load;
    F32x16StorePartial = f32x16_store_partial: stored as ([f32]) Store::store;
    F32x16LoadBf16 = f32x16_load_bf16: loaded as ([u16]) Load::load;
    F32x16StoreBf16 = f32x16_store_bf16: stored as ([u16]) Store::store;
    F64x8LoadPartial = f64x8_load_partial: loaded as ([f64]) Load::load;
    F64x8StorePartial = f64x8_store_partial: stored as ([f64]) Store::store;
    I32x16LoadPartial = i32x16_load_partial: loaded as ([i32]) Load::load;
    I32x16StorePartial = i32x16_store_partial: stored as ([i32]) Store::store;
    I64x8LoadPartial = i64x8_load_partial: loaded as ([i64]) Load::load;
    I64x8StorePartial = i64x8_store_partial: stored as ([i64]) Store::store;
    F64x2Div = f64x2_div: run2 as (vector::F64x2) Zip::zip;
    F64x2Min = f64x2_min: run2 as (vector::F64x2) Zip::zip;
    F64x2Max = f64x2_max: run2 as (vector::F64x2) Zip::zip;
    F64x2Pmin = f64x2_pmin: run2 as (vector::F64x2) Zip::zip;
    F64x2Pmax = f64x2_pmax: run2 as (vector::F64x2) Zip::zip;
    I32x4TruncSatF32x4S = i32x4_trunc_sat_f32x4_s: run1 as (vector::F32x4) Map::map;
    I32x4TruncSatF32x4U = i32x4_trunc_sat_f32x4_u: run1 as (vector::F32x4) Map::map;
    F32x4ConvertI32x4S = f32x4_convert_i32x4_s: run1 as (vector::I32x4) Map::map;
    F32x4ConvertI32x4U = f32x4_convert_i32x4_u: run1 as (vector::U32x4) Map::map;
    I32x4TruncSatF64x2SZero = i32x4_trunc_sat_f64x2_s_zero: run1 as (vector::F64x2) Zero::zero;
    I32x4TruncSatF64x2UZero = i32x4_trunc_sat_f64x2_u_zero: run1 as (vector::F64x2) Zero::zero;
    F64x2ConvertLowI32x4S = f64x2_convert_low_i32x4_s: run1 as (vector::I32x4) Extend::extend;
    F64x2ConvertLowI32x4U = f64x2_convert_low_i32x4_u: run1 as (vector::U32x4) Extend::extend;
    F32x4DemoteF64x2Zero = f32x4_demote_f64x2_zero: run1 as (vector::F64x2) Zero::zero;
    F64x2PromoteLowF32x4 = f64x2_promote_low_f32x4: run1 as (vector::F32x4) Extend::extend;
    I8x64EqMask = i8x64_eq_mask: masked as ([u8]) ValueMask::value_mask;
    I8x64NeMask = i8x64_ne_mask: masks as ([u8]) PairMask::pair_mask;
    U32x16Gather = u32x16_gather: lookup as ([u32]) Lookup::lookup;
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
    fn run1<A: Passed, R: Answered>(&mut self, f: fn(A) -> R) -> Result<()> {
        let k = R::FIRST;
        f(A::take(self, k)?).give(self)
    }

    /// Answers `f` of the values of its first two parameters.
    fn run2<A: Passed, B: Passed, R: Answered>(
        &mut self,
        f: fn(A, B) -> R,
    ) -> Result<()> {
        let k = R::FIRST;
        f(A::take(self, k)?, B::take(self, k + 1)?).give(self)
    }

    /// Answers `f` of the values of its first three parameters.
    fn run3<A: Passed, B: Passed, C: Passed, R: Answered>(
        &mut self,
        f: fn(A, B, C) -> R,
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
        f: fn(A, usize) -> R,
    ) -> Result<()> {
        self.lane(R::FIRST + 1, lanes)?;
        self.run2(f)
    }

    /// Answers `f` of a vector, the lane its second parameter names and a
    /// value, or traps where the lane reaches past `lanes`.
    fn replace<A: Passed, C: Passed, R: Answered>(
        &mut self,
        lanes: u64,
        f: fn(A, usize, C) -> R,
    ) -> Result<()> {
        self.lane(R::FIRST + 1, lanes)?;
        self.run3(f)
    }

    /// Answers `f` of two vectors and the lanes of both its third parameter
    /// names, or traps where a lane reaches past the lanes of both.
    fn shuffle<A: Passed, R: Answered>(
        &mut self,
        f: fn(A, A, U8x16) -> R,
    ) -> Result<()> {
        let lanes: U8x16 = self.array(R::FIRST + 2)?;
        if lanes.iter().any(|&lane| lane >= LANES) {
            bail!(Interrupted, "a shuffle names a lane past {LANES} lanes")
        }
        self.run3(f)
    }

    /// Answers `f` of the slice of its first parameters.
    fn loaded<T: Element, R: Answered>(
        &mut self,
        f: fn(&[T]) -> R,
    ) -> Result<()> {
        let from = self.slice(R::FIRST)?;
        f(&from).give(self)
    }

    /// Writes into the slice of parameter 0 `f` of it and the array at the
    /// address of parameter 2.
    fn stored<T: Element, A: Passed>(
        &mut self,
        f: fn(&mut [T], A),
    ) -> Result<()> {
        let (mut to, a) = (self.slice(0)?, A::take(self, 2)?);
        f(&mut to, a);
        self.write(0, &to)
    }

    /// Answers `f` of the slice of parameters 0 and 1 and the value of
    /// parameter 2.
    fn masked<T: Element + Passed, R: Answered>(
        &mut self,
        f: fn(&[T], T) -> R,
    ) -> Result<()> {
        f(&self.slice(0)?, T::take(self, 2)?).give(self)
    }

    /// Answers `f` of the slices of parameters 0 and 2.
    fn masks<T: Element, R: Answered>(
        &mut self,
        f: fn(&[T], &[T]) -> R,
    ) -> Result<()> {
        f(&self.slice(0)?, &self.slice(2)?).give(self)
    }

    /// Answers `f` of the slice of parameters 1 and 2 and the array at the
    /// address of parameter 3, or traps where an index of the array passes
    /// the slice.
    fn lookup(&mut self, f: fn(&[u32], &U32x16) -> U32x16) -> Result<()> {
        let (from, indices): (Vec<u32>, U32x16) =
            (self.slice(1)?, Passed::take(self, 3)?);
        let count = from.len().to_u64();
        let past = indices.iter().find(|&&it| u64::from(it) >= count);
        if let Some(&index) = past {
            bail!(Interrupted, "index {index} passes the {count} elements")
        }
        f(&from, &indices).give(self)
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
