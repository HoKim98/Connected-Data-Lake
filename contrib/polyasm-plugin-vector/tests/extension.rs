#![feature(float_minimum_maximum)]
#![feature(macro_metavar_expr_concat)]
#![feature(portable_simd)]

use ::core::{array, fmt::Debug};
use ::std::simd::{MaskElement, SimdElement, StdFloat, prelude::*};

use ::polyasm_plugin_vector::{
    __i8x16_shuffle, __i8x16_swizzle, __v128_bitselect, Binary, I8x16, Name,
    Unary, consts::NAMESPACE,
};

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
        $($helper:ident $variant:ident = $name:ident $oracle:expr;)+
    ) => {
        #[test]
        fn test_vector_lanes() {
            $({
                use ::polyasm_plugin_vector::${concat(__, $name)} as function;

                let name = stringify!($name);
                assert_eq!(name.parse(), Ok(Name::$variant));
                check!(@$helper name function $oracle);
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
    (@unary $name:ident $f:ident $oracle:expr) => {
        self::unary($name, |a| $f(a), $oracle)
    };
    (@binary $name:ident $f:ident $oracle:expr) => {
        self::binary($name, |a, b| $f(a, b), $oracle)
    };
    (@shift $name:ident $f:ident $oracle:expr) => {
        self::shift($name, |a, n| $f(a, n), $oracle)
    };
    (@lane $name:ident $f:ident $oracle:expr) => {
        self::lane($name, |a, k| $f(a, k), $oracle)
    };
    (@replace $name:ident $f:ident $oracle:expr) => {
        self::replace($name, |a, k, x| $f(a, k, x), $oracle)
    };
    (@splat $name:ident $f:ident $oracle:expr) => {
        self::splat($name, |a| $f(a), $oracle)
    };
}

check! {
    others: I8x16Shuffle, I8x16Swizzle, V128Bitselect, F32x16Fma, F64x8Fma,
        F32x16Bitselect, F32x16LoadPartial, F32x16StorePartial,
        F64x8LoadPartial, F64x8StorePartial, I32x16LoadPartial,
        I32x16StorePartial, I64x8LoadPartial, I64x8StorePartial,
        MapF32, MapF64, ZipF32,
        ZipF64, ReduceF32, ReduceF64, GatherU32, GatherSumU32, I8x64EqMask,
        I8x64NeMask, U32x16Gather;
    splat I8x16Splat = i8x16_splat Simd::splat;
    splat I16x8Splat = i16x8_splat Simd::splat;
    splat I32x4Splat = i32x4_splat Simd::splat;
    splat I64x2Splat = i64x2_splat Simd::splat;
    splat F32x4Splat = f32x4_splat Simd::splat;
    splat F64x2Splat = f64x2_splat Simd::splat;
    lane I8x16ExtractLaneS = i8x16_extract_lane_s |a: i8x16, k| i32::from(a[k]);
    lane I8x16ExtractLaneU = i8x16_extract_lane_u |a: u8x16, k| i32::from(a[k]);
    lane I16x8ExtractLaneS = i16x8_extract_lane_s |a: i16x8, k| i32::from(a[k]);
    lane I16x8ExtractLaneU = i16x8_extract_lane_u |a: u16x8, k| i32::from(a[k]);
    lane I32x4ExtractLane = i32x4_extract_lane |a: i32x4, k| a[k];
    lane I64x2ExtractLane = i64x2_extract_lane |a: i64x2, k| a[k];
    lane F32x4ExtractLane = f32x4_extract_lane |a: f32x4, k| a[k];
    lane F64x2ExtractLane = f64x2_extract_lane |a: f64x2, k| a[k];
    replace I8x16ReplaceLane = i8x16_replace_lane self::set;
    replace I16x8ReplaceLane = i16x8_replace_lane self::set;
    replace I32x4ReplaceLane = i32x4_replace_lane self::set;
    replace I64x2ReplaceLane = i64x2_replace_lane self::set;
    replace F32x4ReplaceLane = f32x4_replace_lane self::set;
    replace F64x2ReplaceLane = f64x2_replace_lane self::set;
    binary I8x16Eq = i8x16_eq |a: i8x16, b| a.simd_eq(b).to_simd();
    binary I8x16Ne = i8x16_ne |a: i8x16, b| a.simd_ne(b).to_simd();
    binary I8x16LtS = i8x16_lt_s |a: i8x16, b| a.simd_lt(b).to_simd();
    binary I8x16LtU = i8x16_lt_u |a: u8x16, b| a.simd_lt(b).to_simd();
    binary I8x16GtS = i8x16_gt_s |a: i8x16, b| a.simd_gt(b).to_simd();
    binary I8x16GtU = i8x16_gt_u |a: u8x16, b| a.simd_gt(b).to_simd();
    binary I8x16LeS = i8x16_le_s |a: i8x16, b| a.simd_le(b).to_simd();
    binary I8x16LeU = i8x16_le_u |a: u8x16, b| a.simd_le(b).to_simd();
    binary I8x16GeS = i8x16_ge_s |a: i8x16, b| a.simd_ge(b).to_simd();
    binary I8x16GeU = i8x16_ge_u |a: u8x16, b| a.simd_ge(b).to_simd();
    binary I16x8Eq = i16x8_eq |a: i16x8, b| a.simd_eq(b).to_simd();
    binary I16x8Ne = i16x8_ne |a: i16x8, b| a.simd_ne(b).to_simd();
    binary I16x8LtS = i16x8_lt_s |a: i16x8, b| a.simd_lt(b).to_simd();
    binary I16x8LtU = i16x8_lt_u |a: u16x8, b| a.simd_lt(b).to_simd();
    binary I16x8GtS = i16x8_gt_s |a: i16x8, b| a.simd_gt(b).to_simd();
    binary I16x8GtU = i16x8_gt_u |a: u16x8, b| a.simd_gt(b).to_simd();
    binary I16x8LeS = i16x8_le_s |a: i16x8, b| a.simd_le(b).to_simd();
    binary I16x8LeU = i16x8_le_u |a: u16x8, b| a.simd_le(b).to_simd();
    binary I16x8GeS = i16x8_ge_s |a: i16x8, b| a.simd_ge(b).to_simd();
    binary I16x8GeU = i16x8_ge_u |a: u16x8, b| a.simd_ge(b).to_simd();
    binary I32x4Eq = i32x4_eq |a: i32x4, b| a.simd_eq(b).to_simd();
    binary I32x4Ne = i32x4_ne |a: i32x4, b| a.simd_ne(b).to_simd();
    binary I32x4LtS = i32x4_lt_s |a: i32x4, b| a.simd_lt(b).to_simd();
    binary I32x4LtU = i32x4_lt_u |a: u32x4, b| a.simd_lt(b).to_simd();
    binary I32x4GtS = i32x4_gt_s |a: i32x4, b| a.simd_gt(b).to_simd();
    binary I32x4GtU = i32x4_gt_u |a: u32x4, b| a.simd_gt(b).to_simd();
    binary I32x4LeS = i32x4_le_s |a: i32x4, b| a.simd_le(b).to_simd();
    binary I32x4LeU = i32x4_le_u |a: u32x4, b| a.simd_le(b).to_simd();
    binary I32x4GeS = i32x4_ge_s |a: i32x4, b| a.simd_ge(b).to_simd();
    binary I32x4GeU = i32x4_ge_u |a: u32x4, b| a.simd_ge(b).to_simd();
    binary I64x2Eq = i64x2_eq |a: i64x2, b| a.simd_eq(b).to_simd();
    binary I64x2Ne = i64x2_ne |a: i64x2, b| a.simd_ne(b).to_simd();
    binary I64x2LtS = i64x2_lt_s |a: i64x2, b| a.simd_lt(b).to_simd();
    binary I64x2GtS = i64x2_gt_s |a: i64x2, b| a.simd_gt(b).to_simd();
    binary I64x2LeS = i64x2_le_s |a: i64x2, b| a.simd_le(b).to_simd();
    binary I64x2GeS = i64x2_ge_s |a: i64x2, b| a.simd_ge(b).to_simd();
    binary F32x4Eq = f32x4_eq |a: f32x4, b| a.simd_eq(b).to_simd();
    binary F32x4Ne = f32x4_ne |a: f32x4, b| a.simd_ne(b).to_simd();
    binary F32x4Lt = f32x4_lt |a: f32x4, b| a.simd_lt(b).to_simd();
    binary F32x4Gt = f32x4_gt |a: f32x4, b| a.simd_gt(b).to_simd();
    binary F32x4Le = f32x4_le |a: f32x4, b| a.simd_le(b).to_simd();
    binary F32x4Ge = f32x4_ge |a: f32x4, b| a.simd_ge(b).to_simd();
    binary F64x2Eq = f64x2_eq |a: f64x2, b| a.simd_eq(b).to_simd();
    binary F64x2Ne = f64x2_ne |a: f64x2, b| a.simd_ne(b).to_simd();
    binary F64x2Lt = f64x2_lt |a: f64x2, b| a.simd_lt(b).to_simd();
    binary F64x2Gt = f64x2_gt |a: f64x2, b| a.simd_gt(b).to_simd();
    binary F64x2Le = f64x2_le |a: f64x2, b| a.simd_le(b).to_simd();
    binary F64x2Ge = f64x2_ge |a: f64x2, b| a.simd_ge(b).to_simd();
    unary V128Not = v128_not |a: u64x2| !a;
    binary V128And = v128_and |a: u64x2, b| a & b;
    binary V128Andnot = v128_andnot |a: u64x2, b| a & !b;
    binary V128Or = v128_or |a: u64x2, b| a | b;
    binary V128Xor = v128_xor |a: u64x2, b| a ^ b;
    unary V128AnyTrue = v128_any_true
        |a: u64x2| a.simd_ne(Simd::splat(0)).any();
    unary I8x16Abs = i8x16_abs |a: i8x16| a.abs();
    unary I8x16Neg = i8x16_neg |a: i8x16| -a;
    unary I8x16Popcnt = i8x16_popcnt |a: u8x16| a.count_ones();
    unary I8x16AllTrue = i8x16_all_true
        |a: i8x16| a.simd_ne(Simd::splat(0)).all();
    unary I8x16Bitmask = i8x16_bitmask |a: i8x16| self::mask(a.is_negative());
    binary I8x16NarrowI16x8S = i8x16_narrow_i16x8_s |a: i16x8, b| {
        let a: i16x16 = self::join(a, b);
        a.simd_clamp(Simd::splat(-128), Simd::splat(127)).cast::<i8>()
    };
    binary I8x16NarrowI16x8U = i8x16_narrow_i16x8_u |a: i16x8, b| {
        let a: i16x16 = self::join(a, b);
        a.simd_clamp(Simd::splat(0), Simd::splat(255)).cast::<u8>()
    };
    shift I8x16Shl = i8x16_shl |a: i8x16, n| a << Simd::splat(count(n, 8));
    shift I8x16ShrS = i8x16_shr_s |a: i8x16, n| a >> Simd::splat(count(n, 8));
    shift I8x16ShrU = i8x16_shr_u |a: u8x16, n| a >> Simd::splat(count(n, 8));
    binary I8x16Add = i8x16_add |a: i8x16, b| a + b;
    binary I8x16AddSatS = i8x16_add_sat_s |a: i8x16, b| a.saturating_add(b);
    binary I8x16AddSatU = i8x16_add_sat_u |a: u8x16, b| a.saturating_add(b);
    binary I8x16Sub = i8x16_sub |a: i8x16, b| a - b;
    binary I8x16SubSatS = i8x16_sub_sat_s |a: i8x16, b| a.saturating_sub(b);
    binary I8x16SubSatU = i8x16_sub_sat_u |a: u8x16, b| a.saturating_sub(b);
    binary I8x16MinS = i8x16_min_s |a: i8x16, b| a.simd_min(b);
    binary I8x16MinU = i8x16_min_u |a: u8x16, b| a.simd_min(b);
    binary I8x16MaxS = i8x16_max_s |a: i8x16, b| a.simd_max(b);
    binary I8x16MaxU = i8x16_max_u |a: u8x16, b| a.simd_max(b);
    binary I8x16AvgrU = i8x16_avgr_u |a: u8x16, b| {
        let sum = a.cast::<u16>() + b.cast::<u16>() + Simd::splat(1);
        (sum >> Simd::splat(1)).cast::<u8>()
    };
    unary I16x8ExtaddPairwiseI8x16S = i16x8_extadd_pairwise_i8x16_s
        |a: i8x16| self::pairs::<i16, 16, 8>(a.cast());
    unary I16x8ExtaddPairwiseI8x16U = i16x8_extadd_pairwise_i8x16_u
        |a: u8x16| self::pairs::<u16, 16, 8>(a.cast());
    unary I16x8Abs = i16x8_abs |a: i16x8| a.abs();
    unary I16x8Neg = i16x8_neg |a: i16x8| -a;
    binary I16x8Q15mulrSatS = i16x8_q15mulr_sat_s |a: i16x8, b| {
        let product = a.cast::<i32>() * b.cast::<i32>() + Simd::splat(0x4000);
        let product = product >> Simd::splat(15);
        let (low, high) = (Simd::splat(-32768), Simd::splat(32767));
        product.simd_clamp(low, high).cast::<i16>()
    };
    unary I16x8AllTrue = i16x8_all_true
        |a: i16x8| a.simd_ne(Simd::splat(0)).all();
    unary I16x8Bitmask = i16x8_bitmask |a: i16x8| self::mask(a.is_negative());
    binary I16x8NarrowI32x4S = i16x8_narrow_i32x4_s |a: i32x4, b| {
        let a: i32x8 = self::join(a, b);
        a.simd_clamp(Simd::splat(-32768), Simd::splat(32767)).cast::<i16>()
    };
    binary I16x8NarrowI32x4U = i16x8_narrow_i32x4_u |a: i32x4, b| {
        let a: i32x8 = self::join(a, b);
        a.simd_clamp(Simd::splat(0), Simd::splat(65535)).cast::<u16>()
    };
    unary I16x8ExtendLowI8x16S = i16x8_extend_low_i8x16_s
        |a: i8x16| self::part::<_, 16, 8, 0>(a).cast::<i16>();
    unary I16x8ExtendHighI8x16S = i16x8_extend_high_i8x16_s
        |a: i8x16| self::part::<_, 16, 8, 8>(a).cast::<i16>();
    unary I16x8ExtendLowI8x16U = i16x8_extend_low_i8x16_u
        |a: u8x16| self::part::<_, 16, 8, 0>(a).cast::<u16>();
    unary I16x8ExtendHighI8x16U = i16x8_extend_high_i8x16_u
        |a: u8x16| self::part::<_, 16, 8, 8>(a).cast::<u16>();
    shift I16x8Shl = i16x8_shl |a: i16x8, n| a << Simd::splat(count(n, 16));
    shift I16x8ShrS = i16x8_shr_s |a: i16x8, n| a >> Simd::splat(count(n, 16));
    shift I16x8ShrU = i16x8_shr_u |a: u16x8, n| a >> Simd::splat(count(n, 16));
    binary I16x8Add = i16x8_add |a: i16x8, b| a + b;
    binary I16x8AddSatS = i16x8_add_sat_s |a: i16x8, b| a.saturating_add(b);
    binary I16x8AddSatU = i16x8_add_sat_u |a: u16x8, b| a.saturating_add(b);
    binary I16x8Sub = i16x8_sub |a: i16x8, b| a - b;
    binary I16x8SubSatS = i16x8_sub_sat_s |a: i16x8, b| a.saturating_sub(b);
    binary I16x8SubSatU = i16x8_sub_sat_u |a: u16x8, b| a.saturating_sub(b);
    binary I16x8Mul = i16x8_mul |a: i16x8, b| a * b;
    binary I16x8MinS = i16x8_min_s |a: i16x8, b| a.simd_min(b);
    binary I16x8MinU = i16x8_min_u |a: u16x8, b| a.simd_min(b);
    binary I16x8MaxS = i16x8_max_s |a: i16x8, b| a.simd_max(b);
    binary I16x8MaxU = i16x8_max_u |a: u16x8, b| a.simd_max(b);
    binary I16x8AvgrU = i16x8_avgr_u |a: u16x8, b| {
        let sum = a.cast::<u32>() + b.cast::<u32>() + Simd::splat(1);
        (sum >> Simd::splat(1)).cast::<u16>()
    };
    binary I16x8ExtmulLowI8x16S = i16x8_extmul_low_i8x16_s |a: i8x16, b| {
        let a: i16x8 = self::part::<_, 16, 8, 0>(a).cast();
        a * self::part::<_, 16, 8, 0>(b).cast()
    };
    binary I16x8ExtmulHighI8x16S = i16x8_extmul_high_i8x16_s |a: i8x16, b| {
        let a: i16x8 = self::part::<_, 16, 8, 8>(a).cast();
        a * self::part::<_, 16, 8, 8>(b).cast()
    };
    binary I16x8ExtmulLowI8x16U = i16x8_extmul_low_i8x16_u |a: u8x16, b| {
        let a: u16x8 = self::part::<_, 16, 8, 0>(a).cast();
        a * self::part::<_, 16, 8, 0>(b).cast()
    };
    binary I16x8ExtmulHighI8x16U = i16x8_extmul_high_i8x16_u |a: u8x16, b| {
        let a: u16x8 = self::part::<_, 16, 8, 8>(a).cast();
        a * self::part::<_, 16, 8, 8>(b).cast()
    };
    unary I32x4ExtaddPairwiseI16x8S = i32x4_extadd_pairwise_i16x8_s
        |a: i16x8| self::pairs::<i32, 8, 4>(a.cast());
    unary I32x4ExtaddPairwiseI16x8U = i32x4_extadd_pairwise_i16x8_u
        |a: u16x8| self::pairs::<u32, 8, 4>(a.cast());
    unary I32x4Abs = i32x4_abs |a: i32x4| a.abs();
    unary I32x4Neg = i32x4_neg |a: i32x4| -a;
    unary I32x4AllTrue = i32x4_all_true
        |a: i32x4| a.simd_ne(Simd::splat(0)).all();
    unary I32x4Bitmask = i32x4_bitmask |a: i32x4| self::mask(a.is_negative());
    unary I32x4ExtendLowI16x8S = i32x4_extend_low_i16x8_s
        |a: i16x8| self::part::<_, 8, 4, 0>(a).cast::<i32>();
    unary I32x4ExtendHighI16x8S = i32x4_extend_high_i16x8_s
        |a: i16x8| self::part::<_, 8, 4, 4>(a).cast::<i32>();
    unary I32x4ExtendLowI16x8U = i32x4_extend_low_i16x8_u
        |a: u16x8| self::part::<_, 8, 4, 0>(a).cast::<u32>();
    unary I32x4ExtendHighI16x8U = i32x4_extend_high_i16x8_u
        |a: u16x8| self::part::<_, 8, 4, 4>(a).cast::<u32>();
    shift I32x4Shl = i32x4_shl |a: i32x4, n| a << Simd::splat(count(n, 32));
    shift I32x4ShrS = i32x4_shr_s |a: i32x4, n| a >> Simd::splat(count(n, 32));
    shift I32x4ShrU = i32x4_shr_u |a: u32x4, n| a >> Simd::splat(count(n, 32));
    binary I32x4Add = i32x4_add |a: i32x4, b| a + b;
    binary I32x4Sub = i32x4_sub |a: i32x4, b| a - b;
    binary I32x4Mul = i32x4_mul |a: i32x4, b| a * b;
    binary I32x4MinS = i32x4_min_s |a: i32x4, b| a.simd_min(b);
    binary I32x4MinU = i32x4_min_u |a: u32x4, b| a.simd_min(b);
    binary I32x4MaxS = i32x4_max_s |a: i32x4, b| a.simd_max(b);
    binary I32x4MaxU = i32x4_max_u |a: u32x4, b| a.simd_max(b);
    binary I32x4DotI16x8S = i32x4_dot_i16x8_s |a: i16x8, b| {
        self::pairs::<i32, 8, 4>(a.cast::<i32>() * b.cast::<i32>())
    };
    binary I32x4ExtmulLowI16x8S = i32x4_extmul_low_i16x8_s |a: i16x8, b| {
        let a: i32x4 = self::part::<_, 8, 4, 0>(a).cast();
        a * self::part::<_, 8, 4, 0>(b).cast()
    };
    binary I32x4ExtmulHighI16x8S = i32x4_extmul_high_i16x8_s |a: i16x8, b| {
        let a: i32x4 = self::part::<_, 8, 4, 4>(a).cast();
        a * self::part::<_, 8, 4, 4>(b).cast()
    };
    binary I32x4ExtmulLowI16x8U = i32x4_extmul_low_i16x8_u |a: u16x8, b| {
        let a: u32x4 = self::part::<_, 8, 4, 0>(a).cast();
        a * self::part::<_, 8, 4, 0>(b).cast()
    };
    binary I32x4ExtmulHighI16x8U = i32x4_extmul_high_i16x8_u |a: u16x8, b| {
        let a: u32x4 = self::part::<_, 8, 4, 4>(a).cast();
        a * self::part::<_, 8, 4, 4>(b).cast()
    };
    unary I64x2Abs = i64x2_abs |a: i64x2| a.abs();
    unary I64x2Neg = i64x2_neg |a: i64x2| -a;
    unary I64x2AllTrue = i64x2_all_true
        |a: i64x2| a.simd_ne(Simd::splat(0)).all();
    unary I64x2Bitmask = i64x2_bitmask |a: i64x2| self::mask(a.is_negative());
    unary I64x2ExtendLowI32x4S = i64x2_extend_low_i32x4_s
        |a: i32x4| self::part::<_, 4, 2, 0>(a).cast::<i64>();
    unary I64x2ExtendHighI32x4S = i64x2_extend_high_i32x4_s
        |a: i32x4| self::part::<_, 4, 2, 2>(a).cast::<i64>();
    unary I64x2ExtendLowI32x4U = i64x2_extend_low_i32x4_u
        |a: u32x4| self::part::<_, 4, 2, 0>(a).cast::<u64>();
    unary I64x2ExtendHighI32x4U = i64x2_extend_high_i32x4_u
        |a: u32x4| self::part::<_, 4, 2, 2>(a).cast::<u64>();
    shift I64x2Shl = i64x2_shl |a: i64x2, n| a << Simd::splat(count(n, 64));
    shift I64x2ShrS = i64x2_shr_s |a: i64x2, n| a >> Simd::splat(count(n, 64));
    shift I64x2ShrU = i64x2_shr_u |a: u64x2, n| a >> Simd::splat(count(n, 64));
    binary I64x2Add = i64x2_add |a: i64x2, b| a + b;
    binary I64x2Sub = i64x2_sub |a: i64x2, b| a - b;
    binary I64x2Mul = i64x2_mul |a: i64x2, b| a * b;
    binary I64x2ExtmulLowI32x4S = i64x2_extmul_low_i32x4_s |a: i32x4, b| {
        let a: i64x2 = self::part::<_, 4, 2, 0>(a).cast();
        a * self::part::<_, 4, 2, 0>(b).cast()
    };
    binary I64x2ExtmulHighI32x4S = i64x2_extmul_high_i32x4_s |a: i32x4, b| {
        let a: i64x2 = self::part::<_, 4, 2, 2>(a).cast();
        a * self::part::<_, 4, 2, 2>(b).cast()
    };
    binary I64x2ExtmulLowI32x4U = i64x2_extmul_low_i32x4_u |a: u32x4, b| {
        let a: u64x2 = self::part::<_, 4, 2, 0>(a).cast();
        a * self::part::<_, 4, 2, 0>(b).cast()
    };
    binary I64x2ExtmulHighI32x4U = i64x2_extmul_high_i32x4_u |a: u32x4, b| {
        let a: u64x2 = self::part::<_, 4, 2, 2>(a).cast();
        a * self::part::<_, 4, 2, 2>(b).cast()
    };
    unary F32x4Ceil = f32x4_ceil |a: f32x4| a.ceil();
    unary F32x4Floor = f32x4_floor |a: f32x4| a.floor();
    unary F32x4Trunc = f32x4_trunc |a: f32x4| a.trunc();
    unary F32x4Nearest = f32x4_nearest |a: f32x4| a.round_ties_even();
    unary F32x4Abs = f32x4_abs |a: f32x4| a.abs();
    unary F32x4Neg = f32x4_neg |a: f32x4| -a;
    unary F32x4Sqrt = f32x4_sqrt |a: f32x4| a.sqrt();
    binary F32x4Add = f32x4_add |a: f32x4, b| a + b;
    binary F32x4Sub = f32x4_sub |a: f32x4, b| a - b;
    binary F32x4Mul = f32x4_mul |a: f32x4, b| a * b;
    binary F32x4Div = f32x4_div |a: f32x4, b| a / b;
    binary F32x4Min = f32x4_min |a: f32x4, b| self::lanes(a, b, f32::minimum);
    binary F32x4Max = f32x4_max |a: f32x4, b| self::lanes(a, b, f32::maximum);
    binary F32x4Pmin = f32x4_pmin |a: f32x4, b| b.simd_lt(a).select(b, a);
    binary F32x4Pmax = f32x4_pmax |a: f32x4, b| a.simd_lt(b).select(b, a);
    unary F64x2Ceil = f64x2_ceil |a: f64x2| a.ceil();
    unary F64x2Floor = f64x2_floor |a: f64x2| a.floor();
    unary F64x2Trunc = f64x2_trunc |a: f64x2| a.trunc();
    unary F64x2Nearest = f64x2_nearest |a: f64x2| a.round_ties_even();
    unary F64x2Abs = f64x2_abs |a: f64x2| a.abs();
    unary F64x2Neg = f64x2_neg |a: f64x2| -a;
    unary F64x2Sqrt = f64x2_sqrt |a: f64x2| a.sqrt();
    binary F64x2Add = f64x2_add |a: f64x2, b| a + b;
    binary F64x2Sub = f64x2_sub |a: f64x2, b| a - b;
    binary F64x2Mul = f64x2_mul |a: f64x2, b| a * b;
    binary F32x16Add = f32x16_add |a: f32x16, b| a + b;
    binary F32x16Mul = f32x16_mul |a: f32x16, b| a * b;
    binary F64x8Add = f64x8_add |a: f64x8, b| a + b;
    binary F64x8Mul = f64x8_mul |a: f64x8, b| a * b;
    binary I32x16Add = i32x16_add |a: i32x16, b| a + b;
    binary I32x16Mul = i32x16_mul |a: i32x16, b| a * b;
    binary I64x8Add = i64x8_add |a: i64x8, b| a + b;
    binary I64x8Mul = i64x8_mul |a: i64x8, b| a * b;
    binary F32x16Sub = f32x16_sub |a: f32x16, b| a - b;
    binary F32x16Div = f32x16_div |a: f32x16, b| a / b;
    unary F32x16Abs = f32x16_abs |a: f32x16| a.abs();
    binary F32x16Lt = f32x16_lt |a: f32x16, b| a.simd_lt(b).to_simd();
    binary F32x16Ne = f32x16_ne |a: f32x16, b| a.simd_ne(b).to_simd();
    binary F64x2Div = f64x2_div |a: f64x2, b| a / b;
    binary F64x2Min = f64x2_min |a: f64x2, b| self::lanes(a, b, f64::minimum);
    binary F64x2Max = f64x2_max |a: f64x2, b| self::lanes(a, b, f64::maximum);
    binary F64x2Pmin = f64x2_pmin |a: f64x2, b| b.simd_lt(a).select(b, a);
    binary F64x2Pmax = f64x2_pmax |a: f64x2, b| a.simd_lt(b).select(b, a);
    unary I32x4TruncSatF32x4S = i32x4_trunc_sat_f32x4_s
        |a: f32x4| a.cast::<i32>();
    unary I32x4TruncSatF32x4U = i32x4_trunc_sat_f32x4_u
        |a: f32x4| a.cast::<u32>();
    unary F32x4ConvertI32x4S = f32x4_convert_i32x4_s |a: i32x4| a.cast::<f32>();
    unary F32x4ConvertI32x4U = f32x4_convert_i32x4_u |a: u32x4| a.cast::<f32>();
    unary I32x4TruncSatF64x2SZero = i32x4_trunc_sat_f64x2_s_zero
        |a: f64x2| a.cast::<i32>().resize::<4>(0);
    unary I32x4TruncSatF64x2UZero = i32x4_trunc_sat_f64x2_u_zero
        |a: f64x2| a.cast::<u32>().resize::<4>(0);
    unary F64x2ConvertLowI32x4S = f64x2_convert_low_i32x4_s
        |a: i32x4| self::part::<_, 4, 2, 0>(a).cast::<f64>();
    unary F64x2ConvertLowI32x4U = f64x2_convert_low_i32x4_u
        |a: u32x4| self::part::<_, 4, 2, 0>(a).cast::<f64>();
    unary F32x4DemoteF64x2Zero = f32x4_demote_f64x2_zero
        |a: f64x2| a.cast::<f32>().resize::<4>(0.0);
    unary F64x2PromoteLowF32x4 = f64x2_promote_low_f32x4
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
        assert_eq!(__i8x16_shuffle(a, b, lanes), shuffle);
        let swizzle = Simd::from_array(a.map(i8::cast_unsigned))
            .swizzle_dyn(Simd::from_array(lanes));
        assert_eq!(
            __i8x16_swizzle(a, lanes),
            swizzle.to_array().map(u8::cast_signed)
        );
        let (a, b, c): ([u64; 2], [u64; 2], [u64; 2]) =
            (sample(one), sample(other), sample(one + other));
        let (x, y, z) = (
            u64x2::from_array(a),
            u64x2::from_array(b),
            u64x2::from_array(c),
        );
        assert_eq!(__v128_bitselect(a, b, c), ((x & z) | (y & !z)).to_array());
    }
}

/// Runs the map, the zip and the reduce of each floating-point type over
/// every operation.
macro_rules! elements {
    ($($ty:ident),+) => {
        #[test]
        fn test_vector_elements() {
            $({
                use ::polyasm_plugin_vector::{
                    ${concat(__map_, $ty)} as map,
                    ${concat(__reduce_, $ty)} as reduce,
                    ${concat(__zip_, $ty)} as zip,
                };

                let from: [$ty; 21] = sample(0);
                let other: [$ty; 21] = sample(3);
                let maps: [(Unary, fn($ty) -> $ty); 7] = [
                    (Unary::Abs, <$ty>::abs),
                    (Unary::Neg, |x| -x),
                    (Unary::Sqrt, <$ty>::sqrt),
                    (Unary::Ceil, <$ty>::ceil),
                    (Unary::Floor, <$ty>::floor),
                    (Unary::Trunc, <$ty>::trunc),
                    (Unary::Nearest, <$ty>::round_ties_even),
                ];
                for (operation, oracle) in maps {
                    let mut to = [0.0; 21];
                    map(operation, &mut to, &from);
                    let answer = from.map(oracle);
                    assert_eq!(to.bits(), answer.bits(), "{operation:?}");
                }
                let zips: [(Binary, fn($ty, $ty) -> $ty); 7] = [
                    (Binary::Add, |x, y| x + y),
                    (Binary::Sub, |x, y| x - y),
                    (Binary::Mul, |x, y| x * y),
                    (Binary::Div, |x, y| x / y),
                    (Binary::Min, <$ty>::minimum),
                    (Binary::Max, <$ty>::maximum),
                    (Binary::Copysign, <$ty>::copysign),
                ];
                for (operation, oracle) in zips {
                    let mut to = [0.0; 21];
                    zip(operation, &mut to, &from, &other);
                    let answer = array::from_fn::<$ty, 21, _>(|k| {
                        oracle(from[k], other[k])
                    });
                    assert_eq!(to.bits(), answer.bits(), "{operation:?}");
                    let starts = [(1.0, &from[..]), (-2.0, &other[1..])];
                    for (start, from) in starts {
                        let fold = from.iter().copied().fold(start, oracle);
                        let answer = reduce(operation, start, from);
                        assert_eq!(answer.bits(), fold.bits(), "{operation:?}");
                    }
                }
                let every = |operation| match operation {
                    Unary::Abs | Unary::Neg | Unary::Sqrt | Unary::Ceil => 0,
                    Unary::Floor | Unary::Trunc | Unary::Nearest => 1,
                };
                let groups = maps.map(|(operation, _)| every(operation));
                assert_eq!(groups, [0, 0, 0, 0, 1, 1, 1]);
                let every = |operation| match operation {
                    Binary::Add | Binary::Sub | Binary::Mul | Binary::Div => 0,
                    Binary::Min | Binary::Max | Binary::Copysign => 1,
                };
                let groups = zips.map(|(operation, _)| every(operation));
                assert_eq!(groups, [0, 0, 0, 0, 1, 1, 1]);
            })+
        }
    };
}

elements!(f32, f64);

#[test]
fn test_vector_gather() {
    // Each element the gather writes holds the element of the values the
    // index at its place names.
    use ::polyasm_plugin_vector::__gather_u32;

    let from: [u32; 16] = array::from_fn(|k| {
        0x9e37_79b9_u32.wrapping_mul(u32::try_from(k).unwrap() + 1)
    });
    let indices: [u32; 8] =
        array::from_fn(|k| (5 * u32::try_from(k).unwrap() + 3) % 16);
    let mut to = [0; 8];
    __gather_u32(&mut to, &from, &indices);
    assert_eq!(to, indices.map(|k| from[usize::try_from(k).unwrap()]));
    assert_eq!("gather_u32".parse(), Ok(Name::GatherU32));
}

#[test]
fn test_vector_gather_sum() {
    // The summed gather answers the start plus, wrapping, the element of the
    // values each index names, the start alone over no indices.
    use ::polyasm_plugin_vector::__gather_sum_u32;

    let from: [u32; 16] = array::from_fn(|k| {
        0x9e37_79b9_u32.wrapping_mul(u32::try_from(k).unwrap() + 1)
    });
    let indices: [u32; 8] =
        array::from_fn(|k| (5 * u32::try_from(k).unwrap() + 3) % 16);
    let sum = indices.iter().fold(7_u32, |sum, &k| {
        sum.wrapping_add(from[usize::try_from(k).unwrap()])
    });
    assert_eq!(__gather_sum_u32(7, &from, &indices), sum);
    assert_eq!(__gather_sum_u32(7, &from, &[]), 7);
    assert_eq!("gather_sum_u32".parse(), Ok(Name::GatherSumU32));
}

#[test]
fn test_vector_masks() {
    // The masks answer one bit a byte over the first bytes, up to 64, and
    // zero past them.
    use ::polyasm_plugin_vector::{__i8x64_eq_mask, __i8x64_ne_mask};

    let a: [u8; 70] = array::from_fn(|k| u8::try_from(k % 7).unwrap());
    let b: [u8; 70] = array::from_fn(|k| u8::try_from(k % 5).unwrap());
    let bits = |f: &dyn Fn(usize) -> bool| {
        (0..64)
            .filter(|&k| f(k))
            .fold(0_u64, |mask, k| mask | 1 << k)
    };
    assert_eq!(__i8x64_eq_mask(&a, 3), bits(&|k| a[k] == 3));
    assert_eq!(__i8x64_ne_mask(&a, &b), bits(&|k| a[k] != b[k]));
    assert_eq!(__i8x64_eq_mask(&a[..3], 3), 0);
    assert_eq!(__i8x64_eq_mask(&a[..4], 3), 1 << 3);
    assert_eq!(__i8x64_eq_mask(&[], 3), 0);
    assert_eq!(__i8x64_ne_mask(&a[..9], &b), 0x1e0);
    assert_eq!("i8x64_eq_mask".parse(), Ok(Name::I8x64EqMask));
    assert_eq!("i8x64_ne_mask".parse(), Ok(Name::I8x64NeMask));
}

#[test]
fn test_vector_gather_runs() {
    // The gather of sixteen lanes answers the element each index names, and
    // the summed gather over runs of sixteen indices and the indices past
    // them answers the sum in order.
    use ::polyasm_plugin_vector::{__gather_sum_u32, __u32x16_gather};

    let from: [u32; 64] = array::from_fn(|k| {
        0x9e37_79b9_u32.wrapping_mul(u32::try_from(k).unwrap() + 1)
    });
    let indices: [u32; 40] =
        array::from_fn(|k| (7 * u32::try_from(k).unwrap() + 5) % 64);
    let run: [u32; 16] = array::from_fn(|k| indices[k]);
    let lanes = run.map(|k| from[usize::try_from(k).unwrap()]);
    assert_eq!(__u32x16_gather(&from, &run), lanes);
    for count in [1, 2, 16, 17, 21, 32, 40] {
        let sum = indices[..count].iter().fold(3_u32, |sum, &k| {
            sum.wrapping_add(from[usize::try_from(k).unwrap()])
        });
        assert_eq!(__gather_sum_u32(3, &from, &indices[..count]), sum);
    }
    assert_eq!("u32x16_gather".parse(), Ok(Name::U32x16Gather));
}

#[test]
fn test_vector_fma() {
    use ::polyasm_plugin_vector::{__f32x16_fma, __f64x8_fma};
    for (one, other) in self::seeds() {
        let (a, b, c): ([f32; 16], [f32; 16], [f32; 16]) =
            (sample(one), sample(other), sample(one + other));
        let fused = f32x16::from_array(a)
            .mul_add(f32x16::from_array(b), f32x16::from_array(c));
        let answer = __f32x16_fma(a, b, c);
        for (x, y) in answer.into_iter().zip(fused.to_array()) {
            assert!(x.to_bits() == y.to_bits() || (x.is_nan() && y.is_nan()));
        }
        let (a, b, c): ([f64; 8], [f64; 8], [f64; 8]) =
            (sample(one), sample(other), sample(one + other));
        let fused = f64x8::from_array(a)
            .mul_add(f64x8::from_array(b), f64x8::from_array(c));
        let answer = __f64x8_fma(a, b, c);
        for (x, y) in answer.into_iter().zip(fused.to_array()) {
            assert!(x.to_bits() == y.to_bits() || (x.is_nan() && y.is_nan()));
        }
    }
    assert_eq!("f32x16_fma".parse(), Ok(Name::F32x16Fma));
    assert_eq!("f64x8_fma".parse(), Ok(Name::F64x8Fma));
}

#[test]
fn test_vector_partial() {
    use ::polyasm_plugin_vector::{
        __f32x16_bitselect, __f32x16_load_partial, __f32x16_store_partial,
        __f64x8_load_partial, __f64x8_store_partial, __i32x16_load_partial,
        __i32x16_store_partial, __i64x8_load_partial, __i64x8_store_partial,
    };
    for (one, other) in self::seeds() {
        let (a, b): ([f32; 16], [f32; 16]) = (sample(one), sample(other));
        let mask: [i32; 16] = sample(one + other);
        let answer = __f32x16_bitselect(a, b, mask);
        for k in 0..16 {
            let mask = mask[k].cast_unsigned();
            let bits = (a[k].to_bits() & mask) | (b[k].to_bits() & !mask);
            assert_eq!(answer[k].to_bits(), bits);
        }
    }
    let from: [f32; 20] =
        array::from_fn(|k| 1.5 + f32::from(u8::try_from(k).unwrap()));
    for count in [0, 1, 8, 13, 16, 20] {
        let lanes = __f32x16_load_partial(&from[..count]);
        let mut to = [-1.0_f32; 20];
        __f32x16_store_partial(&mut to[..count], lanes);
        for k in 0..20 {
            let held = if k < count.min(16) { from[k] } else { 0.0 };
            assert_eq!(lanes.get(k).copied().unwrap_or_default(), held);
            assert_eq!(to[k], if k < count.min(16) { from[k] } else { -1.0 });
        }
    }
    let from: [f64; 12] =
        array::from_fn(|k| 1.5 + f64::from(u8::try_from(k).unwrap()));
    for count in [0, 1, 5, 8, 12] {
        let lanes = __f64x8_load_partial(&from[..count]);
        let mut to = [-1.0_f64; 12];
        __f64x8_store_partial(&mut to[..count], lanes);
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
        let lanes = __i32x16_load_partial(&from[..count]);
        let mut to = [-100_i32; 20];
        __i32x16_store_partial(&mut to[..count], lanes);
        let pairs = __i64x8_load_partial(&wide[..count]);
        let mut into = [-100_i64; 12];
        __i64x8_store_partial(&mut into[..count], pairs);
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
