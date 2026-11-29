#![feature(float_minimum_maximum)]
#![feature(macro_metavar_expr_concat)]
#![feature(portable_simd)]

use ::core::{array, fmt::Debug};
use ::std::simd::{MaskElement, SimdElement, StdFloat, prelude::*};

use ::polyasm_plugin_vector::{
    AllTrue, AnyTrue, Bitmask, Bitselect, Blend, Coded, Compare, Dot, Elements,
    Extadd, Extend, Extmul, Extract, Fold, Fused, GatedRaised, Gather, Load,
    Lookup, Map, Narrow, PairMask, Pairs, Raised, Replace, Shift, Shuffle,
    Splat, Store, Summed, Swizzle, ValueMask, Zero, Zip,
};
use ::polyasm_plugin_vector::{Binary, I8x16, Name, Unary, consts::NAMESPACE};

/// The count of sample vectors of each lane type.
const SEEDS: usize = 24;

/// The shift counts of each shift.
const COUNTS: [u32; 16] =
    [0, 1, 3, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 200];

/// One lane type: its sample values and the bits of one lane, every NaN
/// alike.
trait Lane: SimdElement + Debug + 'static {
    const SAMPLES: &'static [Self];

    fn word(self) -> u64;
}

/// Implements [`Lane`] and [`Answer`] for each lane type.
macro_rules! lanes {
    ($($ty:ident [$($sample:expr),+ $(,)?] $bits:expr;)+) => {$(
        impl Lane for $ty {
            const SAMPLES: &'static [$ty] = &[$($sample),+];

            fn word(self) -> u64 {
                ($bits)(self)
            }
        }

        impl Answer for $ty {
            fn bits(self) -> Vec<u64> {
                vec![self.word()]
            }
        }
    )+};
}

lanes! {
    i8 [
        0, 1, -1, 2, -2, 7, -8, 63, 64, 100, -100, i8::MIN, i8::MAX, 33,
        -77, 120, -121,
    ] |x: i8| u64::from(x.cast_unsigned());
    u8 [0, 1, 2, 7, 8, 63, 64, 100, 127, 128, 129, 200, 254, 255, 33, 77]
        u64::from;
    i16 [
        0, 1, -1, 2, 300, -300, 127, 128, -129, 255, 256, i16::MIN, i16::MAX,
        12345, -23456, 32000, -32000,
    ] |x: i16| u64::from(x.cast_unsigned());
    u16 [0, 1, 2, 255, 256, 300, 32767, 32768, 40000, 65534, 65535, 12345]
        u64::from;
    i32 [
        0, 1, -1, 2, 7, 65535, 65536, -32769, 40000, i32::MIN, i32::MAX,
        123_456_789, -987_654_321,
    ] |x: i32| u64::from(x.cast_unsigned());
    u32 [
        0, 1, 2, 7, 65535, 65536, 40000, 1 << 31, (1 << 31) - 1, u32::MAX,
        3_000_000_000,
    ] u64::from;
    i64 [
        0, 1, -1, 7, i64::MIN, i64::MAX, 1 << 40, -(1 << 40), 1 << 32,
        123_456_789_012,
    ] i64::cast_unsigned;
    u64 [0, 1, 7, u64::MAX, 1 << 63, 1 << 40, 1 << 32, 123_456_789_012]
        |x: u64| x;
    f32 [
        0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 1.5, 2.5, -2.5, 3.7, -3.2, 1e30,
        -1e30, 4e9, -4e9, 3e9, f32::INFINITY, f32::NEG_INFINITY, f32::NAN,
        1e-40, 16_777_217.0,
    ] |x: f32| if x.is_nan() { u64::MAX } else { x.to_bits().into() };
    f64 [
        0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 1.5, 2.5, -2.5, 3.7, -3.2, 1e300,
        -1e300, 5e9, -5e9, 3e9, 2_147_483_648.0, f64::INFINITY,
        f64::NEG_INFINITY, f64::NAN, 1e-310,
    ] |x: f64| if x.is_nan() { u64::MAX } else { x.to_bits() };
}

/// One answer of a function: the bits of each of its lanes.
trait Answer {
    fn bits(self) -> Vec<u64>;
}

impl<T: Lane, const N: usize> Answer for [T; N] {
    fn bits(self) -> Vec<u64> {
        self.map(Lane::word).to_vec()
    }
}

impl<T: Lane, const N: usize> Answer for Simd<T, N> {
    fn bits(self) -> Vec<u64> {
        self.to_array().bits()
    }
}

impl Answer for bool {
    fn bits(self) -> Vec<u64> {
        vec![self.into()]
    }
}

/// Answers the sample vector `seed` of `N` lanes.
fn sample<T: Lane, const N: usize>(seed: usize) -> [T; N] {
    array::from_fn(|k| T::SAMPLES[(seed + 5 * k) % T::SAMPLES.len()])
}

/// Answers each pair of sample seeds.
fn seeds() -> impl Iterator<Item = (usize, usize)> {
    (0..SEEDS).flat_map(|k| (0..SEEDS).map(move |j| (k, j)))
}

/// Answers the value `count` gives the lanes of a shift.
fn count<T: TryFrom<u32>>(count: u32, bits: u32) -> T {
    T::try_from(count % bits).ok().unwrap()
}

/// Runs `f` and `oracle` over each sample vector.
fn unary<T: Lane, const N: usize, R: Answer, Q: Answer>(
    name: &str,
    f: impl Fn([T; N]) -> R,
    oracle: impl Fn(Simd<T, N>) -> Q,
) {
    for seed in 0..SEEDS {
        let a = sample(seed);
        let answer = oracle(Simd::from_array(a)).bits();
        assert_eq!(f(a).bits(), answer, "{name} {a:?}");
    }
}

/// Runs `f` and `oracle` over each pair of sample vectors.
fn binary<T: Lane, const N: usize, R: Answer, Q: Answer>(
    name: &str,
    f: impl Fn([T; N], [T; N]) -> R,
    oracle: impl Fn(Simd<T, N>, Simd<T, N>) -> Q,
) {
    for (one, other) in self::seeds() {
        let (a, b) = (sample(one), sample(other));
        let answer = oracle(Simd::from_array(a), Simd::from_array(b)).bits();
        assert_eq!(f(a, b).bits(), answer, "{name} {a:?} {b:?}");
    }
}

/// Runs `f` and `oracle` over each sample vector and each shift count.
fn shift<T: Lane, const N: usize>(
    name: &str,
    f: impl Fn([T; N], u32) -> [T; N],
    oracle: impl Fn(Simd<T, N>, u32) -> Simd<T, N>,
) {
    for (seed, count) in (0..SEEDS).flat_map(|k| COUNTS.map(|n| (k, n))) {
        let a = sample(seed);
        let answer = oracle(Simd::from_array(a), count).bits();
        assert_eq!(f(a, count).bits(), answer, "{name} {a:?} {count}");
    }
}

/// Runs `f` and `oracle` over each lane of each sample vector.
fn lane<T: Lane, const N: usize, R: Answer, Q: Answer>(
    name: &str,
    f: impl Fn([T; N], usize) -> R,
    oracle: impl Fn(Simd<T, N>, usize) -> Q,
) {
    for (seed, lane) in (0..SEEDS).flat_map(|k| (0..N).map(move |j| (k, j))) {
        let a = sample(seed);
        let answer = oracle(Simd::from_array(a), lane).bits();
        assert_eq!(f(a, lane).bits(), answer, "{name} {a:?} {lane}");
    }
}

/// Runs `f` and `oracle` over each lane of each sample vector with each
/// sample value.
fn replace<T: Lane, const N: usize>(
    name: &str,
    f: impl Fn([T; N], usize, T) -> [T; N],
    oracle: impl Fn(Simd<T, N>, usize, T) -> Simd<T, N>,
) {
    for (seed, &value) in
        (0..SEEDS).flat_map(|k| T::SAMPLES.iter().map(move |x| (k, x)))
    {
        let a = sample(seed);
        for lane in 0..N {
            let answer = oracle(Simd::from_array(a), lane, value).bits();
            assert_eq!(f(a, lane, value).bits(), answer, "{name} {a:?} {lane}");
        }
    }
}

/// Runs `f` and `oracle` over each sample value.
fn splat<T: Lane, const N: usize>(
    name: &str,
    f: impl Fn(T) -> [T; N],
    oracle: impl Fn(T) -> Simd<T, N>,
) {
    for &value in T::SAMPLES {
        assert_eq!(f(value).bits(), oracle(value).bits(), "{name} {value:?}");
    }
}

/// Answers the lanes of `a` followed by those of `b`.
fn join<T: Lane, const N: usize, const M: usize>(
    a: Simd<T, N>,
    b: Simd<T, N>,
) -> Simd<T, M> {
    Simd::from_slice(&[a.to_array(), b.to_array()].concat())
}

/// Answers the lanes of `a` from the lane `OFFSET` on, `M` of them.
fn part<
    T: Lane + Default,
    const N: usize,
    const M: usize,
    const OFFSET: usize,
>(
    a: Simd<T, N>,
) -> Simd<T, M> {
    a.rotate_elements_left::<OFFSET>().resize::<M>(T::default())
}

/// Answers the sums of each two adjacent lanes of `a`.
fn pairs<T: Lane, const N: usize, const M: usize>(a: Simd<T, N>) -> Simd<T, M>
where
    Simd<T, N>: ::core::ops::Add<Output = Simd<T, N>>,
{
    let (even, odd) = a.deinterleave(a);
    (even + odd).resize::<M>(even[0])
}

/// Runs each function against its `std::simd` oracle, and matches every
/// name of the set.
macro_rules! check {
    (
        others: $($other:ident),+;
        $($helper:ident $variant:ident = $name:ident $trait:ident $method:ident $oracle:expr;)+
    ) => {
        #[test]
        fn test_vector_lanes() {
            $({


                let name = stringify!($name);
                assert_eq!(name.parse(), Ok(Name::$variant));
                check!(@$helper name $variant $trait $method $oracle);
            })+
            let every = |name| match name {
                $(Name::$variant => stringify!($name),)+
                $(Name::$other)|+ => "",
            };
            assert_eq!(every(Name::I8x16Add), "i8x16_add");
            assert_eq!("i8x16_mul".parse::<Name>(), Err(()));
            assert_eq!(NAMESPACE, "vector");
        }
    };
    (@unary $name:ident $variant:ident $trait:ident $method:ident $oracle:expr) => {
        self::unary($name, |a| $trait::<{ Name::$variant }>::$method(a), $oracle)
    };
    (@binary $name:ident $variant:ident $trait:ident $method:ident $oracle:expr) => {
        self::binary($name, |a, b| $trait::<{ Name::$variant }>::$method(a, b), $oracle)
    };
    (@shift $name:ident $variant:ident $trait:ident $method:ident $oracle:expr) => {
        self::shift($name, |a, n| $trait::<{ Name::$variant }>::$method(a, n), $oracle)
    };
    (@lane $name:ident $variant:ident $trait:ident $method:ident $oracle:expr) => {
        self::lane($name, |a, k| $trait::<{ Name::$variant }>::$method(a, k), $oracle)
    };
    (@replace $name:ident $variant:ident $trait:ident $method:ident $oracle:expr) => {
        self::replace($name, |a, k, x| $trait::<{ Name::$variant }>::$method(a, k, x), $oracle)
    };
    (@splat $name:ident $variant:ident $trait:ident $method:ident $oracle:expr) => {
        self::splat($name, |a| $trait::<{ Name::$variant }>::$method(a), $oracle)
    };
}

check! {
    others: I8x16Shuffle, I8x16Swizzle, F32x16FoldPairs8, F32x16FoldPairs4, F32x16FoldPairs2, F32x16FoldPairs1, V128Bitselect, F32x16Fma, F64x8Fma,
        F32x16DotBf16x32Add,
        F32x16DotBf16x32WordsAdd,
        F32x16DotBf16x32WordsLowAdd,
        F32x16DotBf16E2m1Add,
        F32x16Exp,
        F32x16NarrowBf16,
        F32x16WidenBf16,
        U16x32WidenE2m1,
        F32x16NarrowBf16Pairs,
        F32x16WidenE4m3,
        I32x16Evens,
        I32x16Odds,
        F32x16LoadBf16,
        F32x16StoreBf16,
        F32x16RoundBf16,
        F32x16Bitselect, F32x16LoadPartial, F32x16StorePartial,
        F64x8LoadPartial, F64x8StorePartial, I32x16LoadPartial,
        I32x16StorePartial, I64x8LoadPartial, I64x8StorePartial,
        MapF32Abs, MapF32Neg, MapF32Sqrt, MapF32Ceil, MapF32Floor, MapF32Trunc, MapF32Nearest, MapF64Abs, MapF64Neg, MapF64Sqrt, MapF64Ceil, MapF64Floor, MapF64Trunc, MapF64Nearest, ZipF32Add, ZipF32Sub, ZipF32Mul, ZipF32Div, ZipF32Min, ZipF32Max, ZipF32Copysign, ZipF64Add, ZipF64Sub, ZipF64Mul, ZipF64Div, ZipF64Min, ZipF64Max, ZipF64Copysign, ReduceF32AddExact, ReduceF32SubExact, ReduceF32MulExact, ReduceF32DivExact, ReduceF32Min, ReduceF32Max, ReduceF32Copysign, ReduceF64AddExact, ReduceF64SubExact, ReduceF64MulExact, ReduceF64DivExact, ReduceF64Min, ReduceF64Max, ReduceF64Copysign, ReduceF32AddWithinMicro, ReduceF32AddWithinMilli, ReduceF32SubWithinMicro, ReduceF32SubWithinMilli, ReduceF32MulWithinMicro, ReduceF32MulWithinMilli, ReduceF32DivWithinMicro, ReduceF32DivWithinMilli, ReduceF64AddWithinMicro, ReduceF64AddWithinMilli, ReduceF64SubWithinMicro, ReduceF64SubWithinMilli, ReduceF64MulWithinMicro, ReduceF64MulWithinMilli, ReduceF64DivWithinMicro, ReduceF64DivWithinMilli,
        GatherU32, GatherSumU32, I8x64EqMask,
        I8x64NeMask, U32x16Gather, Bf16x64SiluRaise,
        Bf16x64SiluGated;
    splat I8x16Splat = i8x16_splat Splat splat Simd::<i8, 16>::splat;
    splat I16x8Splat = i16x8_splat Splat splat Simd::<i16, 8>::splat;
    splat I32x4Splat = i32x4_splat Splat splat Simd::<i32, 4>::splat;
    splat I64x2Splat = i64x2_splat Splat splat Simd::<i64, 2>::splat;
    splat F32x4Splat = f32x4_splat Splat splat Simd::<f32, 4>::splat;
    splat F64x2Splat = f64x2_splat Splat splat Simd::<f64, 2>::splat;
    lane I8x16ExtractLaneS = i8x16_extract_lane_s Extract extract |a: i8x16, k| i32::from(a[k]);
    lane I8x16ExtractLaneU = i8x16_extract_lane_u Extract extract |a: u8x16, k| i32::from(a[k]);
    lane I16x8ExtractLaneS = i16x8_extract_lane_s Extract extract |a: i16x8, k| i32::from(a[k]);
    lane I16x8ExtractLaneU = i16x8_extract_lane_u Extract extract |a: u16x8, k| i32::from(a[k]);
    lane I32x4ExtractLane = i32x4_extract_lane Extract extract |a: i32x4, k| a[k];
    lane I64x2ExtractLane = i64x2_extract_lane Extract extract |a: i64x2, k| a[k];
    lane F32x4ExtractLane = f32x4_extract_lane Extract extract |a: f32x4, k| a[k];
    lane F64x2ExtractLane = f64x2_extract_lane Extract extract |a: f64x2, k| a[k];
    replace I8x16ReplaceLane = i8x16_replace_lane Replace replace self::set;
    replace I16x8ReplaceLane = i16x8_replace_lane Replace replace self::set;
    replace I32x4ReplaceLane = i32x4_replace_lane Replace replace self::set;
    replace I64x2ReplaceLane = i64x2_replace_lane Replace replace self::set;
    replace F32x4ReplaceLane = f32x4_replace_lane Replace replace self::set;
    replace F64x2ReplaceLane = f64x2_replace_lane Replace replace self::set;
    binary I8x16Eq = i8x16_eq Compare compare |a: i8x16, b| a.simd_eq(b).to_simd();
    binary I8x16Ne = i8x16_ne Compare compare |a: i8x16, b| a.simd_ne(b).to_simd();
    binary I8x16LtS = i8x16_lt_s Compare compare |a: i8x16, b| a.simd_lt(b).to_simd();
    binary I8x16LtU = i8x16_lt_u Compare compare |a: u8x16, b| a.simd_lt(b).to_simd();
    binary I8x16GtS = i8x16_gt_s Compare compare |a: i8x16, b| a.simd_gt(b).to_simd();
    binary I8x16GtU = i8x16_gt_u Compare compare |a: u8x16, b| a.simd_gt(b).to_simd();
    binary I8x16LeS = i8x16_le_s Compare compare |a: i8x16, b| a.simd_le(b).to_simd();
    binary I8x16LeU = i8x16_le_u Compare compare |a: u8x16, b| a.simd_le(b).to_simd();
    binary I8x16GeS = i8x16_ge_s Compare compare |a: i8x16, b| a.simd_ge(b).to_simd();
    binary I8x16GeU = i8x16_ge_u Compare compare |a: u8x16, b| a.simd_ge(b).to_simd();
    binary I16x8Eq = i16x8_eq Compare compare |a: i16x8, b| a.simd_eq(b).to_simd();
    binary I16x8Ne = i16x8_ne Compare compare |a: i16x8, b| a.simd_ne(b).to_simd();
    binary I16x8LtS = i16x8_lt_s Compare compare |a: i16x8, b| a.simd_lt(b).to_simd();
    binary I16x8LtU = i16x8_lt_u Compare compare |a: u16x8, b| a.simd_lt(b).to_simd();
    binary I16x8GtS = i16x8_gt_s Compare compare |a: i16x8, b| a.simd_gt(b).to_simd();
    binary I16x8GtU = i16x8_gt_u Compare compare |a: u16x8, b| a.simd_gt(b).to_simd();
    binary I16x8LeS = i16x8_le_s Compare compare |a: i16x8, b| a.simd_le(b).to_simd();
    binary I16x8LeU = i16x8_le_u Compare compare |a: u16x8, b| a.simd_le(b).to_simd();
    binary I16x8GeS = i16x8_ge_s Compare compare |a: i16x8, b| a.simd_ge(b).to_simd();
    binary I16x8GeU = i16x8_ge_u Compare compare |a: u16x8, b| a.simd_ge(b).to_simd();
    binary I32x4Eq = i32x4_eq Compare compare |a: i32x4, b| a.simd_eq(b).to_simd();
    binary I32x4Ne = i32x4_ne Compare compare |a: i32x4, b| a.simd_ne(b).to_simd();
    binary I32x4LtS = i32x4_lt_s Compare compare |a: i32x4, b| a.simd_lt(b).to_simd();
    binary I32x4LtU = i32x4_lt_u Compare compare |a: u32x4, b| a.simd_lt(b).to_simd();
    binary I32x4GtS = i32x4_gt_s Compare compare |a: i32x4, b| a.simd_gt(b).to_simd();
    binary I32x4GtU = i32x4_gt_u Compare compare |a: u32x4, b| a.simd_gt(b).to_simd();
    binary I32x4LeS = i32x4_le_s Compare compare |a: i32x4, b| a.simd_le(b).to_simd();
    binary I32x4LeU = i32x4_le_u Compare compare |a: u32x4, b| a.simd_le(b).to_simd();
    binary I32x4GeS = i32x4_ge_s Compare compare |a: i32x4, b| a.simd_ge(b).to_simd();
    binary I32x4GeU = i32x4_ge_u Compare compare |a: u32x4, b| a.simd_ge(b).to_simd();
    binary I64x2Eq = i64x2_eq Compare compare |a: i64x2, b| a.simd_eq(b).to_simd();
    binary I64x2Ne = i64x2_ne Compare compare |a: i64x2, b| a.simd_ne(b).to_simd();
    binary I64x2LtS = i64x2_lt_s Compare compare |a: i64x2, b| a.simd_lt(b).to_simd();
    binary I64x2GtS = i64x2_gt_s Compare compare |a: i64x2, b| a.simd_gt(b).to_simd();
    binary I64x2LeS = i64x2_le_s Compare compare |a: i64x2, b| a.simd_le(b).to_simd();
    binary I64x2GeS = i64x2_ge_s Compare compare |a: i64x2, b| a.simd_ge(b).to_simd();
    binary F32x4Eq = f32x4_eq Compare compare |a: f32x4, b| a.simd_eq(b).to_simd();
    binary F32x4Ne = f32x4_ne Compare compare |a: f32x4, b| a.simd_ne(b).to_simd();
    binary F32x4Lt = f32x4_lt Compare compare |a: f32x4, b| a.simd_lt(b).to_simd();
    binary F32x4Gt = f32x4_gt Compare compare |a: f32x4, b| a.simd_gt(b).to_simd();
    binary F32x4Le = f32x4_le Compare compare |a: f32x4, b| a.simd_le(b).to_simd();
    binary F32x4Ge = f32x4_ge Compare compare |a: f32x4, b| a.simd_ge(b).to_simd();
    binary F64x2Eq = f64x2_eq Compare compare |a: f64x2, b| a.simd_eq(b).to_simd();
    binary F64x2Ne = f64x2_ne Compare compare |a: f64x2, b| a.simd_ne(b).to_simd();
    binary F64x2Lt = f64x2_lt Compare compare |a: f64x2, b| a.simd_lt(b).to_simd();
    binary F64x2Gt = f64x2_gt Compare compare |a: f64x2, b| a.simd_gt(b).to_simd();
    binary F64x2Le = f64x2_le Compare compare |a: f64x2, b| a.simd_le(b).to_simd();
    binary F64x2Ge = f64x2_ge Compare compare |a: f64x2, b| a.simd_ge(b).to_simd();
    unary V128Not = v128_not Map map |a: u64x2| !a;
    binary V128And = v128_and Zip zip |a: u64x2, b| a & b;
    binary V128Andnot = v128_andnot Zip zip |a: u64x2, b| a & !b;
    binary V128Or = v128_or Zip zip |a: u64x2, b| a | b;
    binary V128Xor = v128_xor Zip zip |a: u64x2, b| a ^ b;
    unary V128AnyTrue = v128_any_true AnyTrue any_true
        |a: u64x2| a.simd_ne(Simd::splat(0)).any();
    unary I8x16Abs = i8x16_abs Map map |a: i8x16| a.abs();
    unary I8x16Neg = i8x16_neg Map map |a: i8x16| -a;
    unary I8x16Popcnt = i8x16_popcnt Map map |a: u8x16| a.count_ones();
    unary I8x16AllTrue = i8x16_all_true AllTrue all_true
        |a: i8x16| a.simd_ne(Simd::splat(0)).all();
    unary I8x16Bitmask = i8x16_bitmask Bitmask bitmask |a: i8x16| self::mask(a.is_negative());
    binary I8x16NarrowI16x8S = i8x16_narrow_i16x8_s Narrow narrow |a: i16x8, b| {
        let a: i16x16 = self::join(a, b);
        a.simd_clamp(Simd::splat(-128), Simd::splat(127)).cast::<i8>()
    };
    binary I8x16NarrowI16x8U = i8x16_narrow_i16x8_u Narrow narrow |a: i16x8, b| {
        let a: i16x16 = self::join(a, b);
        a.simd_clamp(Simd::splat(0), Simd::splat(255)).cast::<u8>()
    };
    shift I8x16Shl = i8x16_shl Shift shift |a: i8x16, n| a << Simd::splat(count(n, 8));
    shift I8x16ShrS = i8x16_shr_s Shift shift |a: i8x16, n| a >> Simd::splat(count(n, 8));
    shift I8x16ShrU = i8x16_shr_u Shift shift |a: u8x16, n| a >> Simd::splat(count(n, 8));
    binary I8x16Add = i8x16_add Zip zip |a: i8x16, b| a + b;
    binary I8x16AddSatS = i8x16_add_sat_s Zip zip |a: i8x16, b| a.saturating_add(b);
    binary I8x16AddSatU = i8x16_add_sat_u Zip zip |a: u8x16, b| a.saturating_add(b);
    binary I8x16Sub = i8x16_sub Zip zip |a: i8x16, b| a - b;
    binary I8x16SubSatS = i8x16_sub_sat_s Zip zip |a: i8x16, b| a.saturating_sub(b);
    binary I8x16SubSatU = i8x16_sub_sat_u Zip zip |a: u8x16, b| a.saturating_sub(b);
    binary I8x16MinS = i8x16_min_s Zip zip |a: i8x16, b| a.simd_min(b);
    binary I8x16MinU = i8x16_min_u Zip zip |a: u8x16, b| a.simd_min(b);
    binary I8x16MaxS = i8x16_max_s Zip zip |a: i8x16, b| a.simd_max(b);
    binary I8x16MaxU = i8x16_max_u Zip zip |a: u8x16, b| a.simd_max(b);
    binary I8x16AvgrU = i8x16_avgr_u Zip zip |a: u8x16, b| {
        let sum = a.cast::<u16>() + b.cast::<u16>() + Simd::splat(1);
        (sum >> Simd::splat(1)).cast::<u8>()
    };
    unary I16x8ExtaddPairwiseI8x16S = i16x8_extadd_pairwise_i8x16_s Extadd extadd
        |a: i8x16| self::pairs::<i16, 16, 8>(a.cast());
    unary I16x8ExtaddPairwiseI8x16U = i16x8_extadd_pairwise_i8x16_u Extadd extadd
        |a: u8x16| self::pairs::<u16, 16, 8>(a.cast());
    unary I16x8Abs = i16x8_abs Map map |a: i16x8| a.abs();
    unary I16x8Neg = i16x8_neg Map map |a: i16x8| -a;
    binary I16x8Q15mulrSatS = i16x8_q15mulr_sat_s Zip zip |a: i16x8, b| {
        let product = a.cast::<i32>() * b.cast::<i32>() + Simd::splat(0x4000);
        let product = product >> Simd::splat(15);
        let (low, high) = (Simd::splat(-32768), Simd::splat(32767));
        product.simd_clamp(low, high).cast::<i16>()
    };
    unary I16x8AllTrue = i16x8_all_true AllTrue all_true
        |a: i16x8| a.simd_ne(Simd::splat(0)).all();
    unary I16x8Bitmask = i16x8_bitmask Bitmask bitmask |a: i16x8| self::mask(a.is_negative());
    binary I16x8NarrowI32x4S = i16x8_narrow_i32x4_s Narrow narrow |a: i32x4, b| {
        let a: i32x8 = self::join(a, b);
        a.simd_clamp(Simd::splat(-32768), Simd::splat(32767)).cast::<i16>()
    };
    binary I16x8NarrowI32x4U = i16x8_narrow_i32x4_u Narrow narrow |a: i32x4, b| {
        let a: i32x8 = self::join(a, b);
        a.simd_clamp(Simd::splat(0), Simd::splat(65535)).cast::<u16>()
    };
    unary I16x8ExtendLowI8x16S = i16x8_extend_low_i8x16_s Extend extend
        |a: i8x16| self::part::<_, 16, 8, 0>(a).cast::<i16>();
    unary I16x8ExtendHighI8x16S = i16x8_extend_high_i8x16_s Extend extend
        |a: i8x16| self::part::<_, 16, 8, 8>(a).cast::<i16>();
    unary I16x8ExtendLowI8x16U = i16x8_extend_low_i8x16_u Extend extend
        |a: u8x16| self::part::<_, 16, 8, 0>(a).cast::<u16>();
    unary I16x8ExtendHighI8x16U = i16x8_extend_high_i8x16_u Extend extend
        |a: u8x16| self::part::<_, 16, 8, 8>(a).cast::<u16>();
    shift I16x8Shl = i16x8_shl Shift shift |a: i16x8, n| a << Simd::splat(count(n, 16));
    shift I16x8ShrS = i16x8_shr_s Shift shift |a: i16x8, n| a >> Simd::splat(count(n, 16));
    shift I16x8ShrU = i16x8_shr_u Shift shift |a: u16x8, n| a >> Simd::splat(count(n, 16));
    binary I16x8Add = i16x8_add Zip zip |a: i16x8, b| a + b;
    binary I16x8AddSatS = i16x8_add_sat_s Zip zip |a: i16x8, b| a.saturating_add(b);
    binary I16x8AddSatU = i16x8_add_sat_u Zip zip |a: u16x8, b| a.saturating_add(b);
    binary I16x8Sub = i16x8_sub Zip zip |a: i16x8, b| a - b;
    binary I16x8SubSatS = i16x8_sub_sat_s Zip zip |a: i16x8, b| a.saturating_sub(b);
    binary I16x8SubSatU = i16x8_sub_sat_u Zip zip |a: u16x8, b| a.saturating_sub(b);
    binary I16x8Mul = i16x8_mul Zip zip |a: i16x8, b| a * b;
    binary I16x8MinS = i16x8_min_s Zip zip |a: i16x8, b| a.simd_min(b);
    binary I16x8MinU = i16x8_min_u Zip zip |a: u16x8, b| a.simd_min(b);
    binary I16x8MaxS = i16x8_max_s Zip zip |a: i16x8, b| a.simd_max(b);
    binary I16x8MaxU = i16x8_max_u Zip zip |a: u16x8, b| a.simd_max(b);
    binary I16x8AvgrU = i16x8_avgr_u Zip zip |a: u16x8, b| {
        let sum = a.cast::<u32>() + b.cast::<u32>() + Simd::splat(1);
        (sum >> Simd::splat(1)).cast::<u16>()
    };
    binary I16x8ExtmulLowI8x16S = i16x8_extmul_low_i8x16_s Extmul extmul |a: i8x16, b| {
        let a: i16x8 = self::part::<_, 16, 8, 0>(a).cast();
        a * self::part::<_, 16, 8, 0>(b).cast()
    };
    binary I16x8ExtmulHighI8x16S = i16x8_extmul_high_i8x16_s Extmul extmul |a: i8x16, b| {
        let a: i16x8 = self::part::<_, 16, 8, 8>(a).cast();
        a * self::part::<_, 16, 8, 8>(b).cast()
    };
    binary I16x8ExtmulLowI8x16U = i16x8_extmul_low_i8x16_u Extmul extmul |a: u8x16, b| {
        let a: u16x8 = self::part::<_, 16, 8, 0>(a).cast();
        a * self::part::<_, 16, 8, 0>(b).cast()
    };
    binary I16x8ExtmulHighI8x16U = i16x8_extmul_high_i8x16_u Extmul extmul |a: u8x16, b| {
        let a: u16x8 = self::part::<_, 16, 8, 8>(a).cast();
        a * self::part::<_, 16, 8, 8>(b).cast()
    };
    unary I32x4ExtaddPairwiseI16x8S = i32x4_extadd_pairwise_i16x8_s Extadd extadd
        |a: i16x8| self::pairs::<i32, 8, 4>(a.cast());
    unary I32x4ExtaddPairwiseI16x8U = i32x4_extadd_pairwise_i16x8_u Extadd extadd
        |a: u16x8| self::pairs::<u32, 8, 4>(a.cast());
    unary I32x4Abs = i32x4_abs Map map |a: i32x4| a.abs();
    unary I32x4Neg = i32x4_neg Map map |a: i32x4| -a;
    unary I32x4AllTrue = i32x4_all_true AllTrue all_true
        |a: i32x4| a.simd_ne(Simd::splat(0)).all();
    unary I32x4Bitmask = i32x4_bitmask Bitmask bitmask |a: i32x4| self::mask(a.is_negative());
    unary I32x4ExtendLowI16x8S = i32x4_extend_low_i16x8_s Extend extend
        |a: i16x8| self::part::<_, 8, 4, 0>(a).cast::<i32>();
    unary I32x4ExtendHighI16x8S = i32x4_extend_high_i16x8_s Extend extend
        |a: i16x8| self::part::<_, 8, 4, 4>(a).cast::<i32>();
    unary I32x4ExtendLowI16x8U = i32x4_extend_low_i16x8_u Extend extend
        |a: u16x8| self::part::<_, 8, 4, 0>(a).cast::<u32>();
    unary I32x4ExtendHighI16x8U = i32x4_extend_high_i16x8_u Extend extend
        |a: u16x8| self::part::<_, 8, 4, 4>(a).cast::<u32>();
    shift I32x4Shl = i32x4_shl Shift shift |a: i32x4, n| a << Simd::splat(count(n, 32));
    shift I32x4ShrS = i32x4_shr_s Shift shift |a: i32x4, n| a >> Simd::splat(count(n, 32));
    shift I32x4ShrU = i32x4_shr_u Shift shift |a: u32x4, n| a >> Simd::splat(count(n, 32));
    binary I32x4Add = i32x4_add Zip zip |a: i32x4, b| a + b;
    binary I32x4Sub = i32x4_sub Zip zip |a: i32x4, b| a - b;
    binary I32x4Mul = i32x4_mul Zip zip |a: i32x4, b| a * b;
    binary I32x4MinS = i32x4_min_s Zip zip |a: i32x4, b| a.simd_min(b);
    binary I32x4MinU = i32x4_min_u Zip zip |a: u32x4, b| a.simd_min(b);
    binary I32x4MaxS = i32x4_max_s Zip zip |a: i32x4, b| a.simd_max(b);
    binary I32x4MaxU = i32x4_max_u Zip zip |a: u32x4, b| a.simd_max(b);
    binary I32x4DotI16x8S = i32x4_dot_i16x8_s Dot dot |a: i16x8, b| {
        self::pairs::<i32, 8, 4>(a.cast::<i32>() * b.cast::<i32>())
    };
    binary I32x4ExtmulLowI16x8S = i32x4_extmul_low_i16x8_s Extmul extmul |a: i16x8, b| {
        let a: i32x4 = self::part::<_, 8, 4, 0>(a).cast();
        a * self::part::<_, 8, 4, 0>(b).cast()
    };
    binary I32x4ExtmulHighI16x8S = i32x4_extmul_high_i16x8_s Extmul extmul |a: i16x8, b| {
        let a: i32x4 = self::part::<_, 8, 4, 4>(a).cast();
        a * self::part::<_, 8, 4, 4>(b).cast()
    };
    binary I32x4ExtmulLowI16x8U = i32x4_extmul_low_i16x8_u Extmul extmul |a: u16x8, b| {
        let a: u32x4 = self::part::<_, 8, 4, 0>(a).cast();
        a * self::part::<_, 8, 4, 0>(b).cast()
    };
    binary I32x4ExtmulHighI16x8U = i32x4_extmul_high_i16x8_u Extmul extmul |a: u16x8, b| {
        let a: u32x4 = self::part::<_, 8, 4, 4>(a).cast();
        a * self::part::<_, 8, 4, 4>(b).cast()
    };
    unary I64x2Abs = i64x2_abs Map map |a: i64x2| a.abs();
    unary I64x2Neg = i64x2_neg Map map |a: i64x2| -a;
    unary I64x2AllTrue = i64x2_all_true AllTrue all_true
        |a: i64x2| a.simd_ne(Simd::splat(0)).all();
    unary I64x2Bitmask = i64x2_bitmask Bitmask bitmask |a: i64x2| self::mask(a.is_negative());
    unary I64x2ExtendLowI32x4S = i64x2_extend_low_i32x4_s Extend extend
        |a: i32x4| self::part::<_, 4, 2, 0>(a).cast::<i64>();
    unary I64x2ExtendHighI32x4S = i64x2_extend_high_i32x4_s Extend extend
        |a: i32x4| self::part::<_, 4, 2, 2>(a).cast::<i64>();
    unary I64x2ExtendLowI32x4U = i64x2_extend_low_i32x4_u Extend extend
        |a: u32x4| self::part::<_, 4, 2, 0>(a).cast::<u64>();
    unary I64x2ExtendHighI32x4U = i64x2_extend_high_i32x4_u Extend extend
        |a: u32x4| self::part::<_, 4, 2, 2>(a).cast::<u64>();
    shift I64x2Shl = i64x2_shl Shift shift |a: i64x2, n| a << Simd::splat(count(n, 64));
    shift I64x2ShrS = i64x2_shr_s Shift shift |a: i64x2, n| a >> Simd::splat(count(n, 64));
    shift I64x2ShrU = i64x2_shr_u Shift shift |a: u64x2, n| a >> Simd::splat(count(n, 64));
    binary I64x2Add = i64x2_add Zip zip |a: i64x2, b| a + b;
    binary I64x2Sub = i64x2_sub Zip zip |a: i64x2, b| a - b;
    binary I64x2Mul = i64x2_mul Zip zip |a: i64x2, b| a * b;
    binary I64x2ExtmulLowI32x4S = i64x2_extmul_low_i32x4_s Extmul extmul |a: i32x4, b| {
        let a: i64x2 = self::part::<_, 4, 2, 0>(a).cast();
        a * self::part::<_, 4, 2, 0>(b).cast()
    };
    binary I64x2ExtmulHighI32x4S = i64x2_extmul_high_i32x4_s Extmul extmul |a: i32x4, b| {
        let a: i64x2 = self::part::<_, 4, 2, 2>(a).cast();
        a * self::part::<_, 4, 2, 2>(b).cast()
    };
    binary I64x2ExtmulLowI32x4U = i64x2_extmul_low_i32x4_u Extmul extmul |a: u32x4, b| {
        let a: u64x2 = self::part::<_, 4, 2, 0>(a).cast();
        a * self::part::<_, 4, 2, 0>(b).cast()
    };
    binary I64x2ExtmulHighI32x4U = i64x2_extmul_high_i32x4_u Extmul extmul |a: u32x4, b| {
        let a: u64x2 = self::part::<_, 4, 2, 2>(a).cast();
        a * self::part::<_, 4, 2, 2>(b).cast()
    };
    unary F32x4Ceil = f32x4_ceil Map map |a: f32x4| a.ceil();
    unary F32x4Floor = f32x4_floor Map map |a: f32x4| a.floor();
    unary F32x4Trunc = f32x4_trunc Map map |a: f32x4| a.trunc();
    unary F32x4Nearest = f32x4_nearest Map map |a: f32x4| a.round_ties_even();
    unary F32x4Abs = f32x4_abs Map map |a: f32x4| a.abs();
    unary F32x4Neg = f32x4_neg Map map |a: f32x4| -a;
    unary F32x4Sqrt = f32x4_sqrt Map map |a: f32x4| a.sqrt();
    binary F32x4Add = f32x4_add Zip zip |a: f32x4, b| a + b;
    binary F32x4Sub = f32x4_sub Zip zip |a: f32x4, b| a - b;
    binary F32x4Mul = f32x4_mul Zip zip |a: f32x4, b| a * b;
    binary F32x4Div = f32x4_div Zip zip |a: f32x4, b| a / b;
    binary F32x4Min = f32x4_min Zip zip |a: f32x4, b| self::lanes(a, b, f32::minimum);
    binary F32x4Max = f32x4_max Zip zip |a: f32x4, b| self::lanes(a, b, f32::maximum);
    binary F32x4Pmin = f32x4_pmin Zip zip |a: f32x4, b| b.simd_lt(a).select(b, a);
    binary F32x4Pmax = f32x4_pmax Zip zip |a: f32x4, b| a.simd_lt(b).select(b, a);
    unary F64x2Ceil = f64x2_ceil Map map |a: f64x2| a.ceil();
    unary F64x2Floor = f64x2_floor Map map |a: f64x2| a.floor();
    unary F64x2Trunc = f64x2_trunc Map map |a: f64x2| a.trunc();
    unary F64x2Nearest = f64x2_nearest Map map |a: f64x2| a.round_ties_even();
    unary F64x2Abs = f64x2_abs Map map |a: f64x2| a.abs();
    unary F64x2Neg = f64x2_neg Map map |a: f64x2| -a;
    unary F64x2Sqrt = f64x2_sqrt Map map |a: f64x2| a.sqrt();
    binary F64x2Add = f64x2_add Zip zip |a: f64x2, b| a + b;
    binary F64x2Sub = f64x2_sub Zip zip |a: f64x2, b| a - b;
    binary F64x2Mul = f64x2_mul Zip zip |a: f64x2, b| a * b;
    binary F32x16Add = f32x16_add Zip zip |a: f32x16, b| a + b;
    binary F32x16Mul = f32x16_mul Zip zip |a: f32x16, b| a * b;
    binary F64x8Add = f64x8_add Zip zip |a: f64x8, b| a + b;
    binary F64x8Mul = f64x8_mul Zip zip |a: f64x8, b| a * b;
    binary I32x16Add = i32x16_add Zip zip |a: i32x16, b| a + b;
    binary I32x16Mul = i32x16_mul Zip zip |a: i32x16, b| a * b;
    binary I64x8Add = i64x8_add Zip zip |a: i64x8, b| a + b;
    binary I64x8Mul = i64x8_mul Zip zip |a: i64x8, b| a * b;
    binary F32x16Sub = f32x16_sub Zip zip |a: f32x16, b| a - b;
    binary F32x16Div = f32x16_div Zip zip |a: f32x16, b| a / b;
    unary F32x16Abs = f32x16_abs Map map |a: f32x16| a.abs();
    binary F32x16Lt = f32x16_lt Compare compare |a: f32x16, b| a.simd_lt(b).to_simd();
    binary F32x16Ne = f32x16_ne Compare compare |a: f32x16, b| a.simd_ne(b).to_simd();
    binary F64x2Div = f64x2_div Zip zip |a: f64x2, b| a / b;
    binary F64x2Min = f64x2_min Zip zip |a: f64x2, b| self::lanes(a, b, f64::minimum);
    binary F64x2Max = f64x2_max Zip zip |a: f64x2, b| self::lanes(a, b, f64::maximum);
    binary F64x2Pmin = f64x2_pmin Zip zip |a: f64x2, b| b.simd_lt(a).select(b, a);
    binary F64x2Pmax = f64x2_pmax Zip zip |a: f64x2, b| a.simd_lt(b).select(b, a);
    unary I32x4TruncSatF32x4S = i32x4_trunc_sat_f32x4_s Map map
        |a: f32x4| a.cast::<i32>();
    unary I32x4TruncSatF32x4U = i32x4_trunc_sat_f32x4_u Map map
        |a: f32x4| a.cast::<u32>();
    unary F32x4ConvertI32x4S = f32x4_convert_i32x4_s Map map |a: i32x4| a.cast::<f32>();
    unary F32x4ConvertI32x4U = f32x4_convert_i32x4_u Map map |a: u32x4| a.cast::<f32>();
    unary I32x4TruncSatF64x2SZero = i32x4_trunc_sat_f64x2_s_zero Zero zero
        |a: f64x2| a.cast::<i32>().resize::<4>(0);
    unary I32x4TruncSatF64x2UZero = i32x4_trunc_sat_f64x2_u_zero Zero zero
        |a: f64x2| a.cast::<u32>().resize::<4>(0);
    unary F64x2ConvertLowI32x4S = f64x2_convert_low_i32x4_s Extend extend
        |a: i32x4| self::part::<_, 4, 2, 0>(a).cast::<f64>();
    unary F64x2ConvertLowI32x4U = f64x2_convert_low_i32x4_u Extend extend
        |a: u32x4| self::part::<_, 4, 2, 0>(a).cast::<f64>();
    unary F32x4DemoteF64x2Zero = f32x4_demote_f64x2_zero Zero zero
        |a: f64x2| a.cast::<f32>().resize::<4>(0.0);
    unary F64x2PromoteLowF32x4 = f64x2_promote_low_f32x4 Extend extend
        |a: f32x4| self::part::<_, 4, 2, 0>(a).cast::<f64>();
}

/// Answers `a` with `value` in its lane `lane`.
fn set<T: Lane, const N: usize>(
    a: Simd<T, N>,
    lane: usize,
    value: T,
) -> Simd<T, N> {
    let mut a = a;
    a[lane] = value;
    a
}

/// Answers the lanes `f` writes from each two lanes of `a` and `b`.
fn lanes<T: Lane, const N: usize>(
    a: Simd<T, N>,
    b: Simd<T, N>,
    f: impl Fn(T, T) -> T,
) -> Simd<T, N> {
    Simd::from_array(array::from_fn(|k| f(a[k], b[k])))
}

/// Answers the bitmask of `mask`.
fn mask<T: MaskElement, const N: usize>(mask: Mask<T, N>) -> u32 {
    u32::try_from(mask.to_bitmask()).unwrap()
}

#[test]
fn test_vector_shuffles() {
    for (one, other) in self::seeds() {
        let (a, b): (I8x16, I8x16) = (sample(one), sample(other));
        let lanes: [u8; 16] =
            array::from_fn(|k| u8::try_from((7 * k + one) % 32).unwrap());
        let both = [a, b].concat();
        let shuffle = lanes.map(|lane| both[usize::from(lane)]);
        assert_eq!(
            Shuffle::<{ Name::I8x16Shuffle }>::shuffle(a, b, lanes),
            shuffle
        );
        let swizzle = Simd::from_array(a.map(i8::cast_unsigned))
            .swizzle_dyn(Simd::from_array(lanes));
        assert_eq!(
            Swizzle::<{ Name::I8x16Swizzle }>::swizzle(a, lanes),
            swizzle.to_array().map(u8::cast_signed)
        );
        let (a, b, c): ([u64; 2], [u64; 2], [u64; 2]) =
            (sample(one), sample(other), sample(one + other));
        let (x, y, z) = (
            u64x2::from_array(a),
            u64x2::from_array(b),
            u64x2::from_array(c),
        );
        assert_eq!(
            Blend::<{ Name::V128Bitselect }>::blend(a, b, c),
            ((x & z) | (y & !z)).to_array()
        );
    }
}

/// Runs the map, the zip and the reduce of each floating-point type over
/// every operation.
/// One unary function of the slices of one element type and its oracle.
struct MapCase<T> {
    operation: Unary,
    function: fn(&mut [T], &[T]),
    oracle: fn(T) -> T,
}

/// One binary function of the slices of one element type, its fold and its
/// oracle.
struct ZipCase<T> {
    operation: Binary,
    function: fn(&mut [T], &[T], &[T]),
    fold: fn(T, &[T]) -> T,
    oracle: fn(T, T) -> T,
}

/// The negation of one value.
fn negated<T: ::core::ops::Neg<Output = T>>(x: T) -> T {
    -x
}

macro_rules! elements {
    ($($ty:ident $Ty:ident),+) => {
        #[test]
        fn test_vector_elements() {
            $({
                let from: [$ty; 21] = sample(0);
                let other: [$ty; 21] = sample(3);
                let maps: [MapCase<$ty>; 7] = [
                    elements!(@map $ty $Ty Abs <$ty>::abs),
                    elements!(@map $ty $Ty Neg negated::<$ty>),
                    elements!(@map $ty $Ty Sqrt <$ty>::sqrt),
                    elements!(@map $ty $Ty Ceil <$ty>::ceil),
                    elements!(@map $ty $Ty Floor <$ty>::floor),
                    elements!(@map $ty $Ty Trunc <$ty>::trunc),
                    elements!(@map $ty $Ty Nearest <$ty>::round_ties_even),
                ];
                for case in &maps {
                    let mut to = [0.0; 21];
                    (case.function)(&mut to, &from);
                    let answer = from.map(case.oracle);
                    assert_eq!(to.bits(), answer.bits(), "{:?}", case.operation);
                }
                let zips: [ZipCase<$ty>; 7] = [
                    elements!(@zip $ty $Ty Add AddExact <$ty as ::core::ops::Add>::add),
                    elements!(@zip $ty $Ty Sub SubExact <$ty as ::core::ops::Sub>::sub),
                    elements!(@zip $ty $Ty Mul MulExact <$ty as ::core::ops::Mul>::mul),
                    elements!(@zip $ty $Ty Div DivExact <$ty as ::core::ops::Div>::div),
                    elements!(@zip $ty $Ty Min Min <$ty>::minimum),
                    elements!(@zip $ty $Ty Max Max <$ty>::maximum),
                    elements!(@zip $ty $Ty Copysign Copysign <$ty>::copysign),
                ];
                for case in &zips {
                    let mut to = [0.0; 21];
                    (case.function)(&mut to, &from, &other);
                    let answer = array::from_fn::<$ty, 21, _>(|k| {
                        (case.oracle)(from[k], other[k])
                    });
                    assert_eq!(to.bits(), answer.bits(), "{:?}", case.operation);
                    for (start, from) in [(1.0, &from[..]), (-2.0, &other[1..])] {
                        let fold = from.iter().copied().fold(start, case.oracle);
                        let answer = (case.fold)(start, from);
                        assert_eq!(answer.bits(), fold.bits(), "{:?}", case.operation);
                    }
                }
            })+
        }
    };
    (@map $ty:ident $Ty:ident $op:ident $oracle:expr) => {
        MapCase {
            operation: Unary::$op,
            function: <$ty as Elements<{ Name::${concat(Map, $Ty, $op)} }>>::elements,
            oracle: $oracle,
        }
    };
    (@zip $ty:ident $Ty:ident $op:ident $fold:ident $oracle:expr) => {
        ZipCase {
            operation: Binary::$op,
            function: <$ty as Pairs<{ Name::${concat(Zip, $Ty, $op)} }>>::pairs,
            fold: <$ty as Fold<{ Name::${concat(Reduce, $Ty, $fold)} }>>::fold,
            oracle: $oracle,
        }
    };
}

elements!(f32 F32, f64 F64);

#[test]
fn test_vector_gather() {
    // Each element the gather writes holds the element of the values the
    // index at its place names.

    let from: [u32; 16] = array::from_fn(|k| {
        0x9e37_79b9_u32.wrapping_mul(u32::try_from(k).unwrap() + 1)
    });
    let indices: [u32; 8] =
        array::from_fn(|k| (5 * u32::try_from(k).unwrap() + 3) % 16);
    let mut to = [0; 8];
    Gather::<{ Name::GatherU32 }>::gather(&mut to[..], &from[..], &indices[..]);
    assert_eq!(to, indices.map(|k| from[usize::try_from(k).unwrap()]));
    assert_eq!("gather_u32".parse(), Ok(Name::GatherU32));
}

#[test]
fn test_vector_gather_sum() {
    // The summed gather answers the start plus, wrapping, the element of the
    // values each index names, the start alone over no indices.

    let from: [u32; 16] = array::from_fn(|k| {
        0x9e37_79b9_u32.wrapping_mul(u32::try_from(k).unwrap() + 1)
    });
    let indices: [u32; 8] =
        array::from_fn(|k| (5 * u32::try_from(k).unwrap() + 3) % 16);
    let sum = indices.iter().fold(7_u32, |sum, &k| {
        sum.wrapping_add(from[usize::try_from(k).unwrap()])
    });
    assert_eq!(
        Summed::<{ Name::GatherSumU32 }>::summed(
            7_u32,
            &from[..],
            &indices[..]
        ),
        sum
    );
    assert_eq!(
        Summed::<{ Name::GatherSumU32 }>::summed(
            7_u32,
            &from[..],
            &[0_u32; 0][..]
        ),
        7
    );
    assert_eq!("gather_sum_u32".parse(), Ok(Name::GatherSumU32));
}

#[test]
fn test_vector_masks() {
    // The masks answer one bit a byte over the first bytes, up to 64, and
    // zero past them.

    let a: [u8; 70] = array::from_fn(|k| u8::try_from(k % 7).unwrap());
    let b: [u8; 70] = array::from_fn(|k| u8::try_from(k % 5).unwrap());
    let bits = |f: &dyn Fn(usize) -> bool| {
        (0..64)
            .filter(|&k| f(k))
            .fold(0_u64, |mask, k| mask | 1 << k)
    };
    assert_eq!(
        ValueMask::<{ Name::I8x64EqMask }>::value_mask(&a[..], 3),
        bits(&|k| a[k] == 3)
    );
    assert_eq!(
        PairMask::<{ Name::I8x64NeMask }>::pair_mask(&a[..], &b[..]),
        bits(&|k| a[k] != b[k])
    );
    assert_eq!(
        ValueMask::<{ Name::I8x64EqMask }>::value_mask(&a[..3], 3),
        0
    );
    assert_eq!(
        ValueMask::<{ Name::I8x64EqMask }>::value_mask(&a[..4], 3),
        1 << 3
    );
    assert_eq!(
        ValueMask::<{ Name::I8x64EqMask }>::value_mask(&[0_u8; 0][..], 3),
        0
    );
    assert_eq!(
        PairMask::<{ Name::I8x64NeMask }>::pair_mask(&a[..9], &b[..]),
        0x1e0
    );
    assert_eq!("i8x64_eq_mask".parse(), Ok(Name::I8x64EqMask));
    assert_eq!("i8x64_ne_mask".parse(), Ok(Name::I8x64NeMask));
}

#[test]
fn test_vector_gather_runs() {
    // The gather of sixteen lanes answers the element each index names, and
    // the summed gather over runs of sixteen indices and the indices past
    // them answers the sum in order.

    let from: [u32; 64] = array::from_fn(|k| {
        0x9e37_79b9_u32.wrapping_mul(u32::try_from(k).unwrap() + 1)
    });
    let indices: [u32; 40] =
        array::from_fn(|k| (7 * u32::try_from(k).unwrap() + 5) % 64);
    let run: [u32; 16] = array::from_fn(|k| indices[k]);
    let lanes = run.map(|k| from[usize::try_from(k).unwrap()]);
    assert_eq!(
        Lookup::<{ Name::U32x16Gather }>::lookup(&from[..], &run),
        lanes
    );
    for count in [1, 2, 16, 17, 21, 32, 40] {
        let sum = indices[..count].iter().fold(3_u32, |sum, &k| {
            sum.wrapping_add(from[usize::try_from(k).unwrap()])
        });
        assert_eq!(
            Summed::<{ Name::GatherSumU32 }>::summed(
                3_u32,
                &from[..],
                &indices[..count]
            ),
            sum
        );
    }
    assert_eq!("u32x16_gather".parse(), Ok(Name::U32x16Gather));
}

#[test]
fn test_vector_fma() {
    for (one, other) in self::seeds() {
        let (a, b, c): ([f32; 16], [f32; 16], [f32; 16]) =
            (sample(one), sample(other), sample(one + other));
        let fused = f32x16::from_array(a)
            .mul_add(f32x16::from_array(b), f32x16::from_array(c));
        let answer = Fused::<{ Name::F32x16Fma }>::fused(a, b, c);
        for (x, y) in answer.into_iter().zip(fused.to_array()) {
            assert!(x.to_bits() == y.to_bits() || (x.is_nan() && y.is_nan()));
        }
        let (a, b, c): ([f64; 8], [f64; 8], [f64; 8]) =
            (sample(one), sample(other), sample(one + other));
        let fused = f64x8::from_array(a)
            .mul_add(f64x8::from_array(b), f64x8::from_array(c));
        let answer = Fused::<{ Name::F64x8Fma }>::fused(a, b, c);
        for (x, y) in answer.into_iter().zip(fused.to_array()) {
            assert!(x.to_bits() == y.to_bits() || (x.is_nan() && y.is_nan()));
        }
    }
    assert_eq!("f32x16_fma".parse(), Ok(Name::F32x16Fma));
    assert_eq!("f64x8_fma".parse(), Ok(Name::F64x8Fma));
}

#[test]
fn test_vector_partial() {
    for (one, other) in self::seeds() {
        let (a, b): ([f32; 16], [f32; 16]) = (sample(one), sample(other));
        let mask: [i32; 16] = sample(one + other);
        let answer =
            Bitselect::<{ Name::F32x16Bitselect }>::bitselect(a, b, mask);
        for k in 0..16 {
            let mask = mask[k].cast_unsigned();
            let bits = (a[k].to_bits() & mask) | (b[k].to_bits() & !mask);
            assert_eq!(answer[k].to_bits(), bits);
        }
    }
    let from: [f32; 20] =
        array::from_fn(|k| 1.5 + f32::from(u8::try_from(k).unwrap()));
    for count in [0, 1, 8, 13, 16, 20] {
        let lanes = Load::<{ Name::F32x16LoadPartial }>::load(&from[..count]);
        let mut to = [-1.0_f32; 20];
        Store::<{ Name::F32x16StorePartial }>::store(&mut to[..count], lanes);
        for k in 0..20 {
            let held = if k < count.min(16) { from[k] } else { 0.0 };
            assert_eq!(lanes.get(k).copied().unwrap_or_default(), held);
            assert_eq!(to[k], if k < count.min(16) { from[k] } else { -1.0 });
        }
    }
    let from: [f64; 12] =
        array::from_fn(|k| 1.5 + f64::from(u8::try_from(k).unwrap()));
    for count in [0, 1, 5, 8, 12] {
        let lanes = Load::<{ Name::F64x8LoadPartial }>::load(&from[..count]);
        let mut to = [-1.0_f64; 12];
        Store::<{ Name::F64x8StorePartial }>::store(&mut to[..count], lanes);
        for k in 0..12 {
            let held = if k < count.min(8) { from[k] } else { 0.0 };
            assert_eq!(lanes.get(k).copied().unwrap_or_default(), held);
            assert_eq!(to[k], if k < count.min(8) { from[k] } else { -1.0 });
        }
    }
    assert_eq!("f32x16_bitselect".parse(), Ok(Name::F32x16Bitselect));
    assert_eq!("f32x16_load_partial".parse(), Ok(Name::F32x16LoadPartial));
    assert_eq!("f32x16_store_partial".parse(), Ok(Name::F32x16StorePartial));
    assert_eq!("f64x8_load_partial".parse(), Ok(Name::F64x8LoadPartial));
    assert_eq!("f64x8_store_partial".parse(), Ok(Name::F64x8StorePartial));
    let from: [i32; 20] = array::from_fn(|k| 7 - i32::try_from(k).unwrap());
    let wide: [i64; 12] = array::from_fn(|k| 9 - i64::try_from(k).unwrap());
    for count in [0, 1, 5, 8, 12] {
        let lanes = Load::<{ Name::I32x16LoadPartial }>::load(&from[..count]);
        let mut to = [-100_i32; 20];
        Store::<{ Name::I32x16StorePartial }>::store(&mut to[..count], lanes);
        let pairs = Load::<{ Name::I64x8LoadPartial }>::load(&wide[..count]);
        let mut into = [-100_i64; 12];
        Store::<{ Name::I64x8StorePartial }>::store(&mut into[..count], pairs);
        for k in 0..12 {
            assert_eq!(lanes[k], if k < count { from[k] } else { 0 });
            assert_eq!(to[k], if k < count { from[k] } else { -100 });
            let held = if k < count.min(8) { wide[k] } else { 0 };
            assert_eq!(pairs.get(k).copied().unwrap_or_default(), held);
            assert_eq!(into[k], if k < count.min(8) { wide[k] } else { -100 });
        }
    }
    assert_eq!("i32x16_load_partial".parse(), Ok(Name::I32x16LoadPartial));
    assert_eq!("i64x8_store_partial".parse(), Ok(Name::I64x8StorePartial));
}

/// One case of the pair dot as the AVX512-BF16 pair dot of the EPYC 9355
/// answers it: the bits of the accumulator, of the factors of the even and
/// of the odd pair, and of the answer.
struct Pair {
    c: u32,
    even: [u16; 2],
    odd: [u16; 2],
    answer: u32,
}

/// The cases of the pair dot.
const DOT_ADD: [Pair; 11] = [
    Pair {
        c: 0x0000_0100,
        even: [0, 0],
        odd: [0, 0],
        answer: 0,
    },
    Pair {
        c: 0,
        even: [0x0040, 0x3f80],
        odd: [0, 0],
        answer: 0,
    },
    Pair {
        c: 0,
        even: [0x0080, 0x3f00],
        odd: [0, 0],
        answer: 0,
    },
    Pair {
        c: 0,
        even: [0, 0],
        odd: [0x0080, 0x3f00],
        answer: 0,
    },
    Pair {
        c: 0x0080_0000,
        even: [0, 0],
        odd: [0x8080, 0x3f00],
        answer: 0,
    },
    Pair {
        c: 0x0080_0000,
        even: [0x0080, 0x3f80],
        odd: [0x8080, 0x3f00],
        answer: 0x0080_0000,
    },
    Pair {
        c: 0x3f80_0000,
        even: [0x3400, 0x3f80],
        odd: [0x3380, 0x3f80],
        answer: 0x3f80_0001,
    },
    Pair {
        c: 0x8000_0000,
        even: [0, 0],
        odd: [0, 0],
        answer: 0,
    },
    Pair {
        c: 0x8000_0000,
        even: [0x8000, 0x3f80],
        odd: [0x8000, 0x3f80],
        answer: 0x8000_0000,
    },
    Pair {
        c: 0x7f7f_ffff,
        even: [0x7f7f, 0x3f80],
        odd: [0, 0],
        answer: 0x7f80_0000,
    },
    Pair {
        c: 0x4000_0000,
        even: [0x3fc0, 0x4040],
        odd: [0xbf80, 0x4000],
        answer: 0x4090_0000,
    },
];

/// Each lane of the pair dot answers the bits of its case, the odd pair of
/// each lane added first.
#[test]
fn test_vector_dot_add() {
    for (k, case) in DOT_ADD.iter().enumerate() {
        let lane = k % 16;
        let mut a = [0_u16; 32];
        let mut b = [0_u16; 32];
        a[2 * lane] = case.even[0];
        b[2 * lane] = case.even[1];
        a[2 * lane + 1] = case.odd[0];
        b[2 * lane + 1] = case.odd[1];
        let mut acc = [0.0_f32; 16];
        acc[lane] = f32::from_bits(case.c);
        let got = Fused::<{ Name::F32x16DotBf16x32Add }>::fused(acc, a, b);
        assert_eq!(got[lane].to_bits(), case.answer, "case {k}");
    }
    assert_eq!(
        "f32x16_dot_bf16x32_add".parse(),
        Ok(Name::F32x16DotBf16x32Add)
    );
}

/// Each lane of the pair dot over words answers the bits of its case, the
/// lane `2k` the low half of the word `k`.
#[test]
fn test_vector_dot_words_add() {
    for (k, case) in DOT_ADD.iter().enumerate() {
        let lane = k % 16;
        let mut a = [0_u32; 16];
        let mut b = [0_u32; 16];
        a[lane] = u32::from(case.even[0]) | u32::from(case.odd[0]) << 16;
        b[lane] = u32::from(case.even[1]) | u32::from(case.odd[1]) << 16;
        let mut acc = [0.0_f32; 16];
        acc[lane] = f32::from_bits(case.c);
        let got = Fused::<{ Name::F32x16DotBf16x32WordsAdd }>::fused(acc, a, b);
        assert_eq!(got[lane].to_bits(), case.answer, "case {k}");
    }
    assert_eq!(
        "f32x16_dot_bf16x32_words_add".parse(),
        Ok(Name::F32x16DotBf16x32WordsAdd)
    );
}

/// Each lane of the pair dot over words with the low half first answers the
/// bits of its case, the lane `2k + 1` the low half of the word `k`.
#[test]
fn test_vector_dot_words_low_add() {
    for (k, case) in DOT_ADD.iter().enumerate() {
        let lane = k % 16;
        let mut a = [0_u32; 16];
        let mut b = [0_u32; 16];
        a[lane] = u32::from(case.odd[0]) | u32::from(case.even[0]) << 16;
        b[lane] = u32::from(case.odd[1]) | u32::from(case.even[1]) << 16;
        let mut acc = [0.0_f32; 16];
        acc[lane] = f32::from_bits(case.c);
        let got =
            Fused::<{ Name::F32x16DotBf16x32WordsLowAdd }>::fused(acc, a, b);
        assert_eq!(got[lane].to_bits(), case.answer, "case {k}");
    }
    assert_eq!(
        "f32x16_dot_bf16x32_words_low_add".parse(),
        Ok(Name::F32x16DotBf16x32WordsLowAdd)
    );
}

/// The BF16 widening of sixteen lanes over every BF16 pattern: each lane the
/// binary32 of the bits in its high half, and the BF16 narrowing of the
/// widened lanes answers the bits again where they hold no NaN.
#[test]
fn test_vector_widen_bf16() {
    for first in (0..1_usize << 16).step_by(16) {
        let bits: [u16; 16] =
            array::from_fn(|k| u16::try_from(first + k).unwrap_or(0));
        let wide = Map::<{ Name::F32x16WidenBf16 }>::map(bits);
        for (k, lane) in wide.iter().enumerate() {
            assert_eq!(lane.to_bits(), u32::from(bits[k]) << 16, "{first} {k}");
        }
        let back = Map::<{ Name::F32x16NarrowBf16 }>::map(wide);
        for (k, lane) in wide.iter().enumerate() {
            if !lane.is_nan() {
                assert_eq!(back[k], bits[k], "{first} {k}");
            }
        }
    }
    assert_eq!("f32x16_widen_bf16".parse(), Ok(Name::F32x16WidenBf16));
}

#[test]
fn test_vector_widen_e2m1() {
    let values = [0.0_f32, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0];
    for first in (0..256_usize).step_by(16) {
        let codes: [u8; 16] =
            array::from_fn(|k| u8::try_from(first + k).unwrap_or(0));
        let bits = Map::<{ Name::U16x32WidenE2m1 }>::map(codes);
        for (k, &lane) in bits.iter().enumerate() {
            let code = (codes[k / 2] >> (4 * (k % 2))) & 15;
            let size = values[usize::from(code & 7)];
            let value = if code & 8 == 0 { size } else { -size };
            let expected = u16::try_from(value.to_bits() >> 16).unwrap_or(0);
            assert_eq!(lane, expected, "{first} {k}");
        }
    }
    assert_eq!("u16x32_widen_e2m1".parse(), Ok(Name::U16x32WidenE2m1));
}

#[test]
fn test_vector_gated_silu() {
    // The two passes of the gated SiLU of up to 300 BFloat16 elements of bits
    // across their whole range, the exponentials first, answer the
    // composition of their functions a run of sixteen at a time, as many as
    // the slices hold, and keep the elements past them.

    let bits = |at: usize, by: u32| {
        let at = u32::try_from(at).unwrap().wrapping_mul(by) >> 16;
        u16::try_from(at).unwrap()
    };
    let gate: [u16; 300] = array::from_fn(|k| bits(k, 0x9e37_79b9));
    let up: [u16; 300] = array::from_fn(|k| bits(k, 0x85eb_ca6b));
    for count in [0, 1, 16, 37, 64, 70, 200, 300] {
        let mut raised = [0.5_f32; 300];
        Raised::<{ Name::Bf16x64SiluRaise }>::raised(
            &mut raised[..count],
            &gate[..count],
        );
        let mut answer = [0xa5a5_u16; 300];
        GatedRaised::<{ Name::Bf16x64SiluGated }>::gated_raised(
            &mut answer[..count],
            &gate[..count],
            &raised[..count],
            &up[..count],
        );
        let mut expected = [0xa5a5_u16; 300];
        for start in (0..count).step_by(16) {
            let end = count.min(start + 16);
            let value =
                Load::<{ Name::F32x16LoadBf16 }>::load(&gate[start..end]);
            let ups = Load::<{ Name::F32x16LoadBf16 }>::load(&up[start..end]);
            let negated = Zip::<{ Name::F32x16Sub }>::zip([-0.0; 16], value);
            let lanes = Map::<{ Name::F32x16Exp }>::map(negated);
            let below = Zip::<{ Name::F32x16Add }>::zip([1.0; 16], lanes);
            let quotient = Zip::<{ Name::F32x16Div }>::zip(value, below);
            let act = Map::<{ Name::F32x16RoundBf16 }>::map(quotient);
            let out = Zip::<{ Name::F32x16Mul }>::zip(act, ups);
            Store::<{ Name::F32x16StoreBf16 }>::store(
                &mut expected[start..end],
                out,
            );
        }
        assert_eq!(answer, expected, "{count}");
        assert!(raised[count..].iter().all(|&it| it == 0.5));
    }
    assert_eq!("bf16x64_silu_raise".parse(), Ok(Name::Bf16x64SiluRaise));
    assert_eq!("bf16x64_silu_gated".parse(), Ok(Name::Bf16x64SiluGated));
}

#[test]
fn test_vector_dot_bf16_e2m1() {
    for first in (0..1_usize << 12).step_by(37) {
        let a: [u16; 32] = array::from_fn(|k| {
            let bits = u32::try_from(first * 31 + k * 977).unwrap_or(0);
            u16::try_from(bits.rotate_left(7) & 0xffff).unwrap_or(0)
        });
        let codes: [u8; 16] = array::from_fn(|k| {
            u8::try_from((first + k * 29) % 256).unwrap_or(0)
        });
        let c: [f32; 16] = array::from_fn(|k| {
            f32::from(u16::try_from(first + k).unwrap_or(0)) * 0.375 - 7.0
        });
        let weights = Map::<{ Name::U16x32WidenE2m1 }>::map(codes);
        let expected =
            Fused::<{ Name::F32x16DotBf16x32Add }>::fused(c, a, weights);
        let answer =
            Coded::<{ Name::F32x16DotBf16E2m1Add }>::coded(c, &a, &codes);
        assert_eq!(answer.map(f32::to_bits), expected.map(f32::to_bits));
        // Short runs: every element past either slice zero.
        let (few, fewer) = (first % 33, first % 17);
        let mut held = [0_u16; 32];
        held[..few].copy_from_slice(&a[..few]);
        let mut kept = [0_u8; 16];
        kept[..fewer].copy_from_slice(&codes[..fewer]);
        let weights = Map::<{ Name::U16x32WidenE2m1 }>::map(kept);
        let expected =
            Fused::<{ Name::F32x16DotBf16x32Add }>::fused(c, held, weights);
        let answer = Coded::<{ Name::F32x16DotBf16E2m1Add }>::coded(
            c,
            &a[..few],
            &codes[..fewer],
        );
        assert_eq!(answer.map(f32::to_bits), expected.map(f32::to_bits));
    }
    assert_eq!(
        "f32x16_dot_bf16_e2m1_add".parse(),
        Ok(Name::F32x16DotBf16E2m1Add)
    );
}

#[test]
fn test_vector_narrow_bf16_pairs() {
    for first in (0..1_usize << 16).step_by(32) {
        let lanes: [[f32; 16]; 2] = [0, 16].map(|half| {
            array::from_fn(|k| {
                let bits = u32::try_from(first + half + k).unwrap_or(0);
                f32::from_bits(bits.rotate_left(13) ^ 0x3f80_0000)
            })
        });
        let pairs = Narrow::<{ Name::F32x16NarrowBf16Pairs }>::narrow(
            lanes[0], lanes[1],
        );
        let each = lanes.map(Map::<{ Name::F32x16NarrowBf16 }>::map);
        for (k, &bits) in pairs.iter().enumerate() {
            assert_eq!(bits, each[k % 2][k / 2], "{first} {k}");
        }
    }
    assert_eq!(
        "f32x16_narrow_bf16_pairs".parse(),
        Ok(Name::F32x16NarrowBf16Pairs)
    );
}

#[test]
fn test_vector_widen_e4m3() {
    for first in (0..256_usize).step_by(16) {
        let codes: [u8; 16] =
            array::from_fn(|k| u8::try_from(first + k).unwrap_or(0));
        let wide = Map::<{ Name::F32x16WidenE4m3 }>::map(codes);
        for (k, &lane) in wide.iter().enumerate() {
            let code = codes[k];
            let size = match (code >> 3 & 15, code & 7) {
                (15, 7) => f32::NAN,
                (0, m) => f32::from(m) / 512.0,
                (e, m) => {
                    (1.0 + f32::from(m) / 8.0) * 2_f32.powi(i32::from(e) - 7)
                }
            };
            match size.is_nan() {
                true => {
                    let sign = u32::from(code >> 7) << 31;
                    assert_eq!(lane.to_bits(), sign | 0x7ff0_0000, "{code}");
                }
                false => {
                    let value = if code >> 7 == 0 { size } else { -size };
                    assert_eq!(lane.to_bits(), value.to_bits(), "{code}");
                }
            }
        }
    }
    assert_eq!("f32x16_widen_e4m3".parse(), Ok(Name::F32x16WidenE4m3));
}

#[test]
fn test_vector_deinterleave() {
    let a: [i32; 16] = array::from_fn(|k| i32::try_from(k).unwrap_or(0));
    let b: [i32; 16] = array::from_fn(|k| 100 + i32::try_from(k).unwrap_or(0));
    let evens = Zip::<{ Name::I32x16Evens }>::zip(a, b);
    let odds = Zip::<{ Name::I32x16Odds }>::zip(a, b);
    for k in 0..16 {
        let [even, odd] = [2 * k, 2 * k + 1].map(|at| match at < 16 {
            true => a[at],
            false => b[at - 16],
        });
        assert_eq!([evens[k], odds[k]], [even, odd], "{k}");
    }
    assert_eq!("i32x16_evens".parse(), Ok(Name::I32x16Evens));
    assert_eq!("i32x16_odds".parse(), Ok(Name::I32x16Odds));
}

#[test]
fn test_vector_bf16_slices() {
    let bits: [u16; 16] =
        array::from_fn(|k| u16::try_from(k).unwrap_or(0).wrapping_mul(0x1357));
    for n in [0_usize, 5, 16] {
        let wide = Load::<{ Name::F32x16LoadBf16 }>::load(&bits[..n]);
        for (k, lane) in wide.iter().enumerate() {
            let expected = if k < n { u32::from(bits[k]) << 16 } else { 0 };
            assert_eq!(lane.to_bits(), expected, "{n} {k}");
        }
        let mut to = [0xa5a5_u16; 16];
        Store::<{ Name::F32x16StoreBf16 }>::store(&mut to[..n], wide);
        let narrowed = Map::<{ Name::F32x16NarrowBf16 }>::map(wide);
        for (k, &half) in to.iter().enumerate() {
            let expected = if k < n { narrowed[k] } else { 0xa5a5 };
            assert_eq!(half, expected, "{n} {k}");
        }
    }
    for first in (0..1_u32 << 16).step_by(16) {
        let lanes: [f32; 16] = array::from_fn(|k| {
            let bits = first + u32::try_from(k).unwrap_or(0);
            f32::from_bits(bits.rotate_left(11) ^ 0x3f80_0000)
        });
        let round = Map::<{ Name::F32x16RoundBf16 }>::map(lanes);
        let back = Map::<{ Name::F32x16WidenBf16 }>::map(Map::<
            { Name::F32x16NarrowBf16 },
        >::map(lanes));
        let bits = |v: [f32; 16]| v.map(f32::to_bits);
        assert_eq!(bits(round), bits(back), "{first}");
    }
    assert_eq!("f32x16_round_bf16".parse(), Ok(Name::F32x16RoundBf16));
    assert_eq!("f32x16_load_bf16".parse(), Ok(Name::F32x16LoadBf16));
    assert_eq!("f32x16_store_bf16".parse(), Ok(Name::F32x16StoreBf16));
}

/// The four fold steps over sixteen vectors answer in each lane the halving
/// of one vector, its pairs eight, four, two and one lanes apart in turn.
#[test]
fn test_vector_fold_pairs() {
    let rows: [[f32; 16]; 16] = array::from_fn(|r| {
        array::from_fn(|k| (r * 31 + k * 7) as f32 * 0.37 - 11.0)
    });
    let halved = rows.map(|mut lanes| {
        let mut half = 8;
        while half > 0 {
            for k in 0..half {
                lanes[k] += lanes[k + half];
            }
            half /= 2;
        }
        lanes[0]
    });
    let step8: [[f32; 16]; 8] = array::from_fn(|p| {
        Zip::<{ Name::F32x16FoldPairs8 }>::zip(rows[2 * p], rows[2 * p + 1])
    });
    let step4: [[f32; 16]; 4] = array::from_fn(|p| {
        Zip::<{ Name::F32x16FoldPairs4 }>::zip(step8[2 * p], step8[2 * p + 1])
    });
    let step2: [[f32; 16]; 2] = array::from_fn(|p| {
        Zip::<{ Name::F32x16FoldPairs2 }>::zip(step4[2 * p], step4[2 * p + 1])
    });
    let all = Zip::<{ Name::F32x16FoldPairs1 }>::zip(step2[0], step2[1]);
    let mut seen: Vec<u32> = all.iter().map(|x| x.to_bits()).collect();
    let mut want: Vec<u32> = halved.iter().map(|x| x.to_bits()).collect();
    seen.sort_unstable();
    want.sort_unstable();
    assert_eq!(seen, want);
    assert_eq!("f32x16_fold_pairs8".parse(), Ok(Name::F32x16FoldPairs8));
}
