//! The vector extension instruction set of PolyASM: the 128-bit vector
//! instructions of WebAssembly over lanes, the element-wise map, zip and
//! reduce over binary32 and binary64 slices, the gather of 32-bit elements
//! through 32-bit indices, into a slice, summed or into the sixteen lanes of
//! one vector, and the masks of the byte comparisons over a run of up to 64
//! bytes, one bit a byte.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions, is its fallback:
//! a machine spells each function it accelerates with an engine of its own and
//! every other one through that body. A vector function takes the name of its
//! WebAssembly instruction with `_` in place of `.`, and holds the 128 bits of
//! each vector as an array of lanes whose type names the interpretation the
//! instruction gives them, as [`I8x16`] and [`U8x16`] do for the signed and the
//! unsigned one; lane `k` holds the bits from `k` times the lane width on. A
//! machine that accelerates this set spells an engine for every [`Name`].

#![expect(
    clippy::as_conversions,
    reason = "WebAssembly converts lanes as `as` does, saturating to the \
              target and rounding to nearest"
)]
#![feature(core_float_math)]
#![feature(float_minimum_maximum)]
#![feature(macro_metavar_expr_concat)]
#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![no_std]

pub mod consts;

use ::core::{
    array,
    f32::math as binary32,
    f64::math as binary64,
    ops::{Add, Mul},
    str::FromStr,
};

/// Sixteen lanes of `i8`.
pub type I8x16 = [i8; 16];
/// Sixteen lanes of `u8`.
pub type U8x16 = [u8; 16];
/// Eight lanes of `i16`.
pub type I16x8 = [i16; 8];
/// Eight lanes of `u16`.
pub type U16x8 = [u16; 8];
/// Four lanes of `i32`.
pub type I32x4 = [i32; 4];
/// Four lanes of `u32`.
pub type U32x4 = [u32; 4];
/// Two lanes of `i64`.
pub type I64x2 = [i64; 2];
/// Two lanes of `u64`.
pub type U64x2 = [u64; 2];
/// Four lanes of `f32`.
pub type F32x4 = [f32; 4];
/// Two lanes of `f64`.
pub type F64x2 = [f64; 2];
pub type F32x16 = [f32; 16];
pub type F64x8 = [f64; 8];
pub type I32x16 = [i32; 16];
/// Sixteen lanes of `u32`.
pub type U32x16 = [u32; 16];
pub type I64x8 = [i64; 8];

/// One operation over one element of a map, as the WebAssembly operation of
/// its name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Unary {
    Abs,
    Neg,
    Sqrt,
    Ceil,
    Floor,
    Trunc,
    Nearest,
}

/// One operation over two elements of a zip or a reduce, as the WebAssembly
/// operation of its name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Binary {
    Add,
    Sub,
    Mul,
    Div,
    Min,
    Max,
    Copysign,
}

/// The WebAssembly operations over one floating-point element type.
trait Float: Copy {
    /// Answers `operation` over `self`.
    fn unary(self, operation: Unary) -> Self;

    /// Answers `operation` over `self` and `other`.
    fn binary(self, other: Self, operation: Binary) -> Self;
}

/// Implements [`Float`] for each floating-point type through its math.
macro_rules! floats {
    ($($ty:ident $math:ident),+) => {$(
        impl Float for $ty {
            fn unary(self, operation: Unary) -> $ty {
                match operation {
                    Unary::Abs => self.abs(),
                    Unary::Neg => -self,
                    Unary::Sqrt => $math::sqrt(self),
                    Unary::Ceil => $math::ceil(self),
                    Unary::Floor => $math::floor(self),
                    Unary::Trunc => $math::trunc(self),
                    Unary::Nearest => $math::round_ties_even(self),
                }
            }

            fn binary(self, other: $ty, operation: Binary) -> $ty {
                match operation {
                    Binary::Add => self + other,
                    Binary::Sub => self - other,
                    Binary::Mul => self * other,
                    Binary::Div => self / other,
                    Binary::Min => self.minimum(other),
                    Binary::Max => self.maximum(other),
                    Binary::Copysign => self.copysign(other),
                }
            }
        }
    )+};
}

floats!(f32 binary32, f64 binary64);

/// Declares the functions of this set, each with the rule of its body, the
/// types of its lanes and the operation of the rule: the variants of
/// [`Name`] and the `extern "polyasm" fn` of each.
macro_rules! vector {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        /// One function of this set.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Name {
            $($variant,)+
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(stringify!($name) => Ok(Self::$variant),)+
                    _ => Err(()),
                }
            }
        }

        $(#[cfg(not(bootstrap))] vector!(@$rule $types $name $($op)?);)+
    };
    (@shuffle ($v:ty) $name:ident) => {
        /// Answers in each lane `k` the lane `lanes[k]` of `a` followed by
        /// `b`.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: $v,
            b: $v,
            lanes: U8x16,
        ) -> $v {
            array::from_fn(|k| match usize::from(lanes[k]) {
                lane @ 0..16 => a[lane],
                lane => b[lane - 16],
            })
        }
    };
    (@swizzle ($v:ty) $name:ident) => {
        /// Answers in each lane `k` the lane `lanes[k]` of `a`, and zero
        /// past the last lane of `a`.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: $v,
            lanes: U8x16,
        ) -> $v {
            array::from_fn(|k| {
                a.get(usize::from(lanes[k])).copied().unwrap_or_default()
            })
        }
    };
    (@splat ($v:ty: $t:ty) $name:ident) => {
        /// Answers the vector whose every lane holds `value`.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(value: $t) -> $v {
            [value; _]
        }
    };
    (@extract ($v:ty => $r:ty) $name:ident) => {
        /// Answers the lane `lane` of `a`, widened.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, lane: usize) -> $r {
            a[lane].into()
        }
    };
    (@extract ($v:ty: $t:ty) $name:ident) => {
        /// Answers the lane `lane` of `a`.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, lane: usize) -> $t {
            a[lane]
        }
    };
    (@replace ($v:ty: $t:ty) $name:ident) => {
        /// Answers `a` with `value` in its lane `lane`.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: $v,
            lane: usize,
            value: $t,
        ) -> $v {
            let mut a = a;
            a[lane] = value;
            a
        }
    };
    (@map ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers in each lane the operation over the lane of `a`.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> $r {
            a.map($op)
        }
    };
    (@map ($v:ty) $name:ident $op:expr) => {
        vector!(@map ($v => $v) $name $op);
    };
    (@zip ($v:ty) $name:ident $op:expr) => {
        /// Answers in each lane the operation over the lanes of `a` and `b`.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $v {
            self::zip(a, b, $op)
        }
    };
    (@fused ($v:ty) $name:ident $op:expr) => {
        /// Answers in each lane the operation over the lanes of `a`, `b`
        /// and `c`.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: $v,
            b: $v,
            c: $v,
        ) -> $v {
            array::from_fn(|k| ($op)(a[k], b[k], c[k]))
        }
    };
    (@compare ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers in each lane all ones where the comparison holds of the
        /// lanes of `a` and `b`, and zero elsewhere.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $r {
            self::zip(a, b, |x, y| if ($op)(x, y) { !0 } else { 0 })
        }
    };
    (@compare ($v:ty) $name:ident $op:expr) => {
        vector!(@compare ($v => $v) $name $op);
    };
    (@shift ($v:ty) $name:ident $op:expr) => {
        /// Answers each lane of `a` shifted by `count` modulo the lane width.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, count: u32) -> $v {
            a.map(|x| ($op)(x, count))
        }
    };
    (@select ($v:ty) $name:ident) => {
        /// Answers the bits of `a` where `c` holds ones, and those of `b`
        /// where `c` holds zeros.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: $v,
            b: $v,
            c: $v,
        ) -> $v {
            array::from_fn(|k| (a[k] & c[k]) | (b[k] & !c[k]))
        }
    };
    (@bitselect ($v:ty: $m:ty) $name:ident) => {
        /// Answers the bits of each lane of `a` where `c` holds ones, and
        /// those of `b` where `c` holds zeros.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: $v,
            b: $v,
            c: $m,
        ) -> $v {
            array::from_fn(|k| {
                let (x, y, mask) = (a[k].to_bits(), b[k].to_bits(), c[k]);
                let mask = mask.cast_unsigned();
                f32::from_bits((x & mask) | (y & !mask))
            })
        }
    };
    (@load ($v:ty: $t:ty) $name:ident) => {
        /// Answers the elements of `from` in the first lanes, as many as the
        /// lanes hold, and zero in each lane past them.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(from: &[$t]) -> $v {
            array::from_fn(|k| from.get(k).copied().unwrap_or_default())
        }
    };
    (@store ($v:ty: $t:ty) $name:ident) => {
        /// Writes the first lanes of `a` into the elements of `to`, as many
        /// as `to` holds up to the lanes of `a`.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(to: &mut [$t], a: $v) {
            for (to, x) in to.iter_mut().zip(a) {
                *to = x;
            }
        }
    };
    (@mask ($t:ty: $m:ty) $name:ident $op:expr) => {
        /// Answers one at each bit `k` where the comparison holds of the
        /// element `k` of `a` and `value`, over the first elements of `a`, as
        /// many as the bits hold, and zero at each bit past them.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: &[$t], value: $t) -> $m {
            let bits = a.iter().zip(0..<$m>::BITS);
            bits.fold(0, |mask, (&x, k)| mask | <$m>::from(($op)(x, value)) << k)
        }
    };
    (@masks ($t:ty: $m:ty) $name:ident $op:expr) => {
        /// Answers one at each bit `k` where the comparison holds of the
        /// elements `k` of `a` and `b`, over the first elements of both, as
        /// many as the bits hold, and zero at each bit past them.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: &[$t], b: &[$t]) -> $m {
            let bits = a.iter().zip(b).zip(0..<$m>::BITS);
            bits.fold(0, |mask, ((&x, &y), k)| {
                mask | <$m>::from(($op)(x, y)) << k
            })
        }
    };
    (@any ($v:ty) $name:ident) => {
        /// Answers `true` where a bit of `a` holds one.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> bool {
            a.iter().any(|&x| x != 0)
        }
    };
    (@all ($v:ty) $name:ident) => {
        /// Answers `true` where every lane of `a` holds a bit of one.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> bool {
            a.iter().all(|&x| x != 0)
        }
    };
    (@bitmask ($v:ty) $name:ident) => {
        /// Answers the sign bit of each lane `k` of `a` at the bit `k`.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> u32 {
            a.iter().rev().fold(0, |mask, &x| (mask << 1) | u32::from(x < 0))
        }
    };
    (@narrow ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers the lanes of `a` followed by those of `b`, each narrowed
        /// with saturation.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $r {
            let n = a.len();
            array::from_fn(|k| ($op)(if k < n { a[k] } else { b[k - n] }))
        }
    };
    (@extend ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers the lanes of `a` from the lane of the operation on, each
        /// widened.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> $r {
            array::from_fn(|k| a[k + $op].into())
        }
    };
    (@extmul ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers the products of the lanes of `a` and `b` from the lane of
        /// the operation on, each widened.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $r {
            array::from_fn(|k| self::product(a[k + $op], b[k + $op]))
        }
    };
    (@extadd ($v:ty => $r:ty) $name:ident) => {
        /// Answers the sums of each two adjacent lanes of `a`, widened.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> $r {
            array::from_fn(|k| self::sum(a[2 * k], a[2 * k + 1]))
        }
    };
    (@dot ($v:ty => $r:ty) $name:ident) => {
        /// Answers the sums of the widened products of each two adjacent
        /// lanes of `a` and `b`, wrapping.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $r {
            array::from_fn(|k| {
                let low: i32 = self::product(a[2 * k], b[2 * k]);
                low.wrapping_add(self::product(a[2 * k + 1], b[2 * k + 1]))
            })
        }
    };
    (@zero ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers the operation over each lane of `a`, followed by lanes of
        /// zero.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> $r {
            array::from_fn(|k| a.get(k).map_or_else(Default::default, $op))
        }
    };
    (@elements ($t:ty) $name:ident) => {
        /// Writes into each element of `to` the operation over the element
        /// of `from` at its place, through [`self::map`] of that operation.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            operation: Unary,
            to: &mut [$t],
            from: &[$t],
        ) {
            let mut each =
                |operation| self::map(to, from, |x: $t| x.unary(operation));
            match operation {
                Unary::Abs => each(Unary::Abs),
                Unary::Neg => each(Unary::Neg),
                Unary::Sqrt => each(Unary::Sqrt),
                Unary::Ceil => each(Unary::Ceil),
                Unary::Floor => each(Unary::Floor),
                Unary::Trunc => each(Unary::Trunc),
                Unary::Nearest => each(Unary::Nearest),
            }
        }
    };
    (@pairs ($t:ty) $name:ident) => {
        /// Writes into each element of `to` the operation over the elements
        /// of `a` and `b` at its place.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            operation: Binary,
            to: &mut [$t],
            a: &[$t],
            b: &[$t],
        ) {
            for ((to, &x), &y) in to.iter_mut().zip(a).zip(b) {
                *to = x.binary(y, operation);
            }
        }
    };
    (@fold ($t:ty) $name:ident) => {
        /// Answers `start` folded with each element of `from` in order
        /// through the operation.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            operation: Binary,
            start: $t,
            from: &[$t],
        ) -> $t {
            from.iter().fold(start, |sum, &x| sum.binary(x, operation))
        }
    };
    (@gather ($t:ty) $name:ident) => {
        /// Writes into each element of `to` the element of `from` the index
        /// at its place in `indices` names.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            to: &mut [$t],
            from: &[$t],
            indices: &[u32],
        ) {
            for (to, &index) in to.iter_mut().zip(indices) {
                *to = from[usize::try_from(index).unwrap_or(usize::MAX)];
            }
        }
    };
    (@summed ($t:ty) $name:ident) => {
        /// Answers `start` plus, wrapping, the element of `from` each index
        /// of `indices` names: the first index ahead of the rest, so a gather
        /// of one index runs no loop, then, for a rest of a count in
        /// [`consts::GATHERED`], the runs of sixteen indices through
        /// [`__u32x16_gather`] into sixteen lanes of sums in a function of
        /// its own, so the gather of fewer indices holds its registers alone,
        /// then the indices past them four a step in two chains.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            start: $t,
            from: &[$t],
            indices: &[u32],
        ) -> $t {
            let at = |index: u32| usize::try_from(index).unwrap_or(usize::MAX);
            let Some((&first, rest)) = indices.split_first() else {
                return start;
            };
            let sum = start.wrapping_add(from[at(first)]);
            if rest.is_empty() {
                return sum;
            }
            if consts::GATHERED.contains(&rest.len()) {
                return ${concat($name, _runs)}(sum, from, rest);
            }
            ${concat($name, _quads)}(sum, from, rest)
        }

        /// Answers `sum` plus, wrapping, the element of `from` each index of
        /// `rest` names: the runs of sixteen indices through
        /// [`__u32x16_gather`] into sixteen lanes of sums, then the indices
        /// past them four a step in two chains.
        #[inline(never)]
        fn ${concat($name, _runs)}(sum: $t, from: &[$t], rest: &[u32]) -> $t {
            let (runs, last) = rest.as_chunks::<16>();
            let mut lanes: I32x16 = [0; 16];
            for run in runs {
                let found = self::__u32x16_gather(from, run);
                let found = found.map(u32::cast_signed);
                lanes = self::__i32x16_add(lanes, found);
            }
            let each = |sum: $t, &lane: &i32| {
                sum.wrapping_add(lane.cast_unsigned())
            };
            ${concat($name, _quads)}(lanes.iter().fold(sum, each), from, last)
        }

        /// Answers `sum` plus, wrapping, the element of `from` each index of
        /// `rest` names, four a step in two chains.
        #[inline(always)]
        fn ${concat($name, _quads)}(sum: $t, from: &[$t], rest: &[u32]) -> $t {
            let at = |index: u32| usize::try_from(index).unwrap_or(usize::MAX);
            let (quads, last) = rest.as_chunks::<4>();
            let [mut low, mut high] = [sum, 0];
            for &[w, x, y, z] in quads {
                low = low.wrapping_add(from[at(w)]).wrapping_add(from[at(x)]);
                high = high.wrapping_add(from[at(y)]).wrapping_add(from[at(z)]);
            }
            for &index in last {
                low = low.wrapping_add(from[at(index)]);
            }
            low.wrapping_add(high)
        }
    };
    (@lookup ($v:ty: $t:ty) $name:ident) => {
        /// Answers in each lane `k` the element of `from` the lane `k` of
        /// `indices` names.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            from: &[$t],
            indices: &U32x16,
        ) -> $v {
            indices.map(|index| {
                from[usize::try_from(index).unwrap_or(usize::MAX)]
            })
        }
    };
}

vector! {
    I8x16Shuffle = i8x16_shuffle: shuffle(I8x16);
    I8x16Swizzle = i8x16_swizzle: swizzle(I8x16);
    I8x16Splat = i8x16_splat: splat(I8x16: i8);
    I16x8Splat = i16x8_splat: splat(I16x8: i16);
    I32x4Splat = i32x4_splat: splat(I32x4: i32);
    I64x2Splat = i64x2_splat: splat(I64x2: i64);
    F32x4Splat = f32x4_splat: splat(F32x4: f32);
    F64x2Splat = f64x2_splat: splat(F64x2: f64);
    I8x16ExtractLaneS = i8x16_extract_lane_s: extract(I8x16 => i32);
    I8x16ExtractLaneU = i8x16_extract_lane_u: extract(U8x16 => i32);
    I16x8ExtractLaneS = i16x8_extract_lane_s: extract(I16x8 => i32);
    I16x8ExtractLaneU = i16x8_extract_lane_u: extract(U16x8 => i32);
    I32x4ExtractLane = i32x4_extract_lane: extract(I32x4: i32);
    I64x2ExtractLane = i64x2_extract_lane: extract(I64x2: i64);
    F32x4ExtractLane = f32x4_extract_lane: extract(F32x4: f32);
    F64x2ExtractLane = f64x2_extract_lane: extract(F64x2: f64);
    I8x16ReplaceLane = i8x16_replace_lane: replace(I8x16: i8);
    I16x8ReplaceLane = i16x8_replace_lane: replace(I16x8: i16);
    I32x4ReplaceLane = i32x4_replace_lane: replace(I32x4: i32);
    I64x2ReplaceLane = i64x2_replace_lane: replace(I64x2: i64);
    F32x4ReplaceLane = f32x4_replace_lane: replace(F32x4: f32);
    F64x2ReplaceLane = f64x2_replace_lane: replace(F64x2: f64);
    I8x16Eq = i8x16_eq: compare(I8x16) |a, b| a == b;
    I8x16Ne = i8x16_ne: compare(I8x16) |a, b| a != b;
    I8x16LtS = i8x16_lt_s: compare(I8x16) |a, b| a < b;
    I8x16LtU = i8x16_lt_u: compare(U8x16) |a, b| a < b;
    I8x16GtS = i8x16_gt_s: compare(I8x16) |a, b| a > b;
    I8x16GtU = i8x16_gt_u: compare(U8x16) |a, b| a > b;
    I8x16LeS = i8x16_le_s: compare(I8x16) |a, b| a <= b;
    I8x16LeU = i8x16_le_u: compare(U8x16) |a, b| a <= b;
    I8x16GeS = i8x16_ge_s: compare(I8x16) |a, b| a >= b;
    I8x16GeU = i8x16_ge_u: compare(U8x16) |a, b| a >= b;
    I16x8Eq = i16x8_eq: compare(I16x8) |a, b| a == b;
    I16x8Ne = i16x8_ne: compare(I16x8) |a, b| a != b;
    I16x8LtS = i16x8_lt_s: compare(I16x8) |a, b| a < b;
    I16x8LtU = i16x8_lt_u: compare(U16x8) |a, b| a < b;
    I16x8GtS = i16x8_gt_s: compare(I16x8) |a, b| a > b;
    I16x8GtU = i16x8_gt_u: compare(U16x8) |a, b| a > b;
    I16x8LeS = i16x8_le_s: compare(I16x8) |a, b| a <= b;
    I16x8LeU = i16x8_le_u: compare(U16x8) |a, b| a <= b;
    I16x8GeS = i16x8_ge_s: compare(I16x8) |a, b| a >= b;
    I16x8GeU = i16x8_ge_u: compare(U16x8) |a, b| a >= b;
    I32x4Eq = i32x4_eq: compare(I32x4) |a, b| a == b;
    I32x4Ne = i32x4_ne: compare(I32x4) |a, b| a != b;
    I32x4LtS = i32x4_lt_s: compare(I32x4) |a, b| a < b;
    I32x4LtU = i32x4_lt_u: compare(U32x4) |a, b| a < b;
    I32x4GtS = i32x4_gt_s: compare(I32x4) |a, b| a > b;
    I32x4GtU = i32x4_gt_u: compare(U32x4) |a, b| a > b;
    I32x4LeS = i32x4_le_s: compare(I32x4) |a, b| a <= b;
    I32x4LeU = i32x4_le_u: compare(U32x4) |a, b| a <= b;
    I32x4GeS = i32x4_ge_s: compare(I32x4) |a, b| a >= b;
    I32x4GeU = i32x4_ge_u: compare(U32x4) |a, b| a >= b;
    I64x2Eq = i64x2_eq: compare(I64x2) |a, b| a == b;
    I64x2Ne = i64x2_ne: compare(I64x2) |a, b| a != b;
    I64x2LtS = i64x2_lt_s: compare(I64x2) |a, b| a < b;
    I64x2GtS = i64x2_gt_s: compare(I64x2) |a, b| a > b;
    I64x2LeS = i64x2_le_s: compare(I64x2) |a, b| a <= b;
    I64x2GeS = i64x2_ge_s: compare(I64x2) |a, b| a >= b;
    F32x4Eq = f32x4_eq: compare(F32x4 => I32x4) |a, b| a == b;
    F32x4Ne = f32x4_ne: compare(F32x4 => I32x4) |a, b| a != b;
    F32x4Lt = f32x4_lt: compare(F32x4 => I32x4) |a, b| a < b;
    F32x4Gt = f32x4_gt: compare(F32x4 => I32x4) |a, b| a > b;
    F32x4Le = f32x4_le: compare(F32x4 => I32x4) |a, b| a <= b;
    F32x4Ge = f32x4_ge: compare(F32x4 => I32x4) |a, b| a >= b;
    F64x2Eq = f64x2_eq: compare(F64x2 => I64x2) |a, b| a == b;
    F64x2Ne = f64x2_ne: compare(F64x2 => I64x2) |a, b| a != b;
    F64x2Lt = f64x2_lt: compare(F64x2 => I64x2) |a, b| a < b;
    F64x2Gt = f64x2_gt: compare(F64x2 => I64x2) |a, b| a > b;
    F64x2Le = f64x2_le: compare(F64x2 => I64x2) |a, b| a <= b;
    F64x2Ge = f64x2_ge: compare(F64x2 => I64x2) |a, b| a >= b;
    V128Not = v128_not: map(U64x2) |a: u64| !a;
    V128And = v128_and: zip(U64x2) |a, b| a & b;
    V128Andnot = v128_andnot: zip(U64x2) |a, b| a & !b;
    V128Or = v128_or: zip(U64x2) |a, b| a | b;
    V128Xor = v128_xor: zip(U64x2) |a, b| a ^ b;
    V128Bitselect = v128_bitselect: select(U64x2);
    V128AnyTrue = v128_any_true: any(U64x2);
    I8x16Abs = i8x16_abs: map(I8x16) i8::wrapping_abs;
    I8x16Neg = i8x16_neg: map(I8x16) i8::wrapping_neg;
    I8x16Popcnt = i8x16_popcnt: map(U8x16) |a: u8| a.count_ones() as u8;
    I8x16AllTrue = i8x16_all_true: all(I8x16);
    I8x16Bitmask = i8x16_bitmask: bitmask(I8x16);
    I8x16NarrowI16x8S = i8x16_narrow_i16x8_s:
        narrow(I16x8 => I8x16) |a: i16| a.clamp(-128, 127) as i8;
    I8x16NarrowI16x8U = i8x16_narrow_i16x8_u:
        narrow(I16x8 => U8x16) |a: i16| a.clamp(0, 255) as u8;
    I8x16Shl = i8x16_shl: shift(I8x16) i8::wrapping_shl;
    I8x16ShrS = i8x16_shr_s: shift(I8x16) i8::wrapping_shr;
    I8x16ShrU = i8x16_shr_u: shift(U8x16) u8::wrapping_shr;
    I8x16Add = i8x16_add: zip(I8x16) i8::wrapping_add;
    I8x16AddSatS = i8x16_add_sat_s: zip(I8x16) i8::saturating_add;
    I8x16AddSatU = i8x16_add_sat_u: zip(U8x16) u8::saturating_add;
    I8x16Sub = i8x16_sub: zip(I8x16) i8::wrapping_sub;
    I8x16SubSatS = i8x16_sub_sat_s: zip(I8x16) i8::saturating_sub;
    I8x16SubSatU = i8x16_sub_sat_u: zip(U8x16) u8::saturating_sub;
    I8x16MinS = i8x16_min_s: zip(I8x16) i8::min;
    I8x16MinU = i8x16_min_u: zip(U8x16) u8::min;
    I8x16MaxS = i8x16_max_s: zip(I8x16) i8::max;
    I8x16MaxU = i8x16_max_u: zip(U8x16) u8::max;
    I8x16AvgrU = i8x16_avgr_u: zip(U8x16) |a, b| (a | b) - ((a ^ b) >> 1);
    I16x8ExtaddPairwiseI8x16S = i16x8_extadd_pairwise_i8x16_s:
        extadd(I8x16 => I16x8);
    I16x8ExtaddPairwiseI8x16U = i16x8_extadd_pairwise_i8x16_u:
        extadd(U8x16 => U16x8);
    I16x8Abs = i16x8_abs: map(I16x8) i16::wrapping_abs;
    I16x8Neg = i16x8_neg: map(I16x8) i16::wrapping_neg;
    I16x8Q15mulrSatS = i16x8_q15mulr_sat_s: zip(I16x8) |a: i16, b: i16| {
        let product = (i32::from(a) * i32::from(b) + 0x4000) >> 15;
        product.clamp(-32768, 32767) as i16
    };
    I16x8AllTrue = i16x8_all_true: all(I16x8);
    I16x8Bitmask = i16x8_bitmask: bitmask(I16x8);
    I16x8NarrowI32x4S = i16x8_narrow_i32x4_s:
        narrow(I32x4 => I16x8) |a: i32| a.clamp(-32768, 32767) as i16;
    I16x8NarrowI32x4U = i16x8_narrow_i32x4_u:
        narrow(I32x4 => U16x8) |a: i32| a.clamp(0, 65535) as u16;
    I16x8ExtendLowI8x16S = i16x8_extend_low_i8x16_s: extend(I8x16 => I16x8) 0;
    I16x8ExtendHighI8x16S = i16x8_extend_high_i8x16_s:
        extend(I8x16 => I16x8) 8;
    I16x8ExtendLowI8x16U = i16x8_extend_low_i8x16_u: extend(U8x16 => U16x8) 0;
    I16x8ExtendHighI8x16U = i16x8_extend_high_i8x16_u:
        extend(U8x16 => U16x8) 8;
    I16x8Shl = i16x8_shl: shift(I16x8) i16::wrapping_shl;
    I16x8ShrS = i16x8_shr_s: shift(I16x8) i16::wrapping_shr;
    I16x8ShrU = i16x8_shr_u: shift(U16x8) u16::wrapping_shr;
    I16x8Add = i16x8_add: zip(I16x8) i16::wrapping_add;
    I16x8AddSatS = i16x8_add_sat_s: zip(I16x8) i16::saturating_add;
    I16x8AddSatU = i16x8_add_sat_u: zip(U16x8) u16::saturating_add;
    I16x8Sub = i16x8_sub: zip(I16x8) i16::wrapping_sub;
    I16x8SubSatS = i16x8_sub_sat_s: zip(I16x8) i16::saturating_sub;
    I16x8SubSatU = i16x8_sub_sat_u: zip(U16x8) u16::saturating_sub;
    I16x8Mul = i16x8_mul: zip(I16x8) i16::wrapping_mul;
    I16x8MinS = i16x8_min_s: zip(I16x8) i16::min;
    I16x8MinU = i16x8_min_u: zip(U16x8) u16::min;
    I16x8MaxS = i16x8_max_s: zip(I16x8) i16::max;
    I16x8MaxU = i16x8_max_u: zip(U16x8) u16::max;
    I16x8AvgrU = i16x8_avgr_u: zip(U16x8) |a, b| (a | b) - ((a ^ b) >> 1);
    I16x8ExtmulLowI8x16S = i16x8_extmul_low_i8x16_s: extmul(I8x16 => I16x8) 0;
    I16x8ExtmulHighI8x16S = i16x8_extmul_high_i8x16_s:
        extmul(I8x16 => I16x8) 8;
    I16x8ExtmulLowI8x16U = i16x8_extmul_low_i8x16_u: extmul(U8x16 => U16x8) 0;
    I16x8ExtmulHighI8x16U = i16x8_extmul_high_i8x16_u:
        extmul(U8x16 => U16x8) 8;
    I32x4ExtaddPairwiseI16x8S = i32x4_extadd_pairwise_i16x8_s:
        extadd(I16x8 => I32x4);
    I32x4ExtaddPairwiseI16x8U = i32x4_extadd_pairwise_i16x8_u:
        extadd(U16x8 => U32x4);
    I32x4Abs = i32x4_abs: map(I32x4) i32::wrapping_abs;
    I32x4Neg = i32x4_neg: map(I32x4) i32::wrapping_neg;
    I32x4AllTrue = i32x4_all_true: all(I32x4);
    I32x4Bitmask = i32x4_bitmask: bitmask(I32x4);
    I32x4ExtendLowI16x8S = i32x4_extend_low_i16x8_s: extend(I16x8 => I32x4) 0;
    I32x4ExtendHighI16x8S = i32x4_extend_high_i16x8_s:
        extend(I16x8 => I32x4) 4;
    I32x4ExtendLowI16x8U = i32x4_extend_low_i16x8_u: extend(U16x8 => U32x4) 0;
    I32x4ExtendHighI16x8U = i32x4_extend_high_i16x8_u:
        extend(U16x8 => U32x4) 4;
    I32x4Shl = i32x4_shl: shift(I32x4) i32::wrapping_shl;
    I32x4ShrS = i32x4_shr_s: shift(I32x4) i32::wrapping_shr;
    I32x4ShrU = i32x4_shr_u: shift(U32x4) u32::wrapping_shr;
    I32x4Add = i32x4_add: zip(I32x4) i32::wrapping_add;
    I32x4Sub = i32x4_sub: zip(I32x4) i32::wrapping_sub;
    I32x4Mul = i32x4_mul: zip(I32x4) i32::wrapping_mul;
    I32x4MinS = i32x4_min_s: zip(I32x4) i32::min;
    I32x4MinU = i32x4_min_u: zip(U32x4) u32::min;
    I32x4MaxS = i32x4_max_s: zip(I32x4) i32::max;
    I32x4MaxU = i32x4_max_u: zip(U32x4) u32::max;
    I32x4DotI16x8S = i32x4_dot_i16x8_s: dot(I16x8 => I32x4);
    I32x4ExtmulLowI16x8S = i32x4_extmul_low_i16x8_s: extmul(I16x8 => I32x4) 0;
    I32x4ExtmulHighI16x8S = i32x4_extmul_high_i16x8_s:
        extmul(I16x8 => I32x4) 4;
    I32x4ExtmulLowI16x8U = i32x4_extmul_low_i16x8_u: extmul(U16x8 => U32x4) 0;
    I32x4ExtmulHighI16x8U = i32x4_extmul_high_i16x8_u:
        extmul(U16x8 => U32x4) 4;
    I64x2Abs = i64x2_abs: map(I64x2) i64::wrapping_abs;
    I64x2Neg = i64x2_neg: map(I64x2) i64::wrapping_neg;
    I64x2AllTrue = i64x2_all_true: all(I64x2);
    I64x2Bitmask = i64x2_bitmask: bitmask(I64x2);
    I64x2ExtendLowI32x4S = i64x2_extend_low_i32x4_s: extend(I32x4 => I64x2) 0;
    I64x2ExtendHighI32x4S = i64x2_extend_high_i32x4_s:
        extend(I32x4 => I64x2) 2;
    I64x2ExtendLowI32x4U = i64x2_extend_low_i32x4_u: extend(U32x4 => U64x2) 0;
    I64x2ExtendHighI32x4U = i64x2_extend_high_i32x4_u:
        extend(U32x4 => U64x2) 2;
    I64x2Shl = i64x2_shl: shift(I64x2) i64::wrapping_shl;
    I64x2ShrS = i64x2_shr_s: shift(I64x2) i64::wrapping_shr;
    I64x2ShrU = i64x2_shr_u: shift(U64x2) u64::wrapping_shr;
    I64x2Add = i64x2_add: zip(I64x2) i64::wrapping_add;
    I64x2Sub = i64x2_sub: zip(I64x2) i64::wrapping_sub;
    I64x2Mul = i64x2_mul: zip(I64x2) i64::wrapping_mul;
    I64x2ExtmulLowI32x4S = i64x2_extmul_low_i32x4_s: extmul(I32x4 => I64x2) 0;
    I64x2ExtmulHighI32x4S = i64x2_extmul_high_i32x4_s:
        extmul(I32x4 => I64x2) 2;
    I64x2ExtmulLowI32x4U = i64x2_extmul_low_i32x4_u: extmul(U32x4 => U64x2) 0;
    I64x2ExtmulHighI32x4U = i64x2_extmul_high_i32x4_u:
        extmul(U32x4 => U64x2) 2;
    F32x4Ceil = f32x4_ceil: map(F32x4) binary32::ceil;
    F32x4Floor = f32x4_floor: map(F32x4) binary32::floor;
    F32x4Trunc = f32x4_trunc: map(F32x4) binary32::trunc;
    F32x4Nearest = f32x4_nearest: map(F32x4) binary32::round_ties_even;
    F32x4Abs = f32x4_abs: map(F32x4) f32::abs;
    F32x4Neg = f32x4_neg: map(F32x4) |a: f32| -a;
    F32x4Sqrt = f32x4_sqrt: map(F32x4) binary32::sqrt;
    F32x4Add = f32x4_add: zip(F32x4) |a, b| a + b;
    F32x4Sub = f32x4_sub: zip(F32x4) |a, b| a - b;
    F32x4Mul = f32x4_mul: zip(F32x4) |a, b| a * b;
    F32x4Div = f32x4_div: zip(F32x4) |a, b| a / b;
    F32x4Min = f32x4_min: zip(F32x4) f32::minimum;
    F32x4Max = f32x4_max: zip(F32x4) f32::maximum;
    F32x4Pmin = f32x4_pmin: zip(F32x4) |a, b| if b < a { b } else { a };
    F32x4Pmax = f32x4_pmax: zip(F32x4) |a, b| if a < b { b } else { a };
    F64x2Ceil = f64x2_ceil: map(F64x2) binary64::ceil;
    F64x2Floor = f64x2_floor: map(F64x2) binary64::floor;
    F64x2Trunc = f64x2_trunc: map(F64x2) binary64::trunc;
    F64x2Nearest = f64x2_nearest: map(F64x2) binary64::round_ties_even;
    F64x2Abs = f64x2_abs: map(F64x2) f64::abs;
    F64x2Neg = f64x2_neg: map(F64x2) |a: f64| -a;
    F64x2Sqrt = f64x2_sqrt: map(F64x2) binary64::sqrt;
    F64x2Add = f64x2_add: zip(F64x2) |a, b| a + b;
    F64x2Sub = f64x2_sub: zip(F64x2) |a, b| a - b;
    F64x2Mul = f64x2_mul: zip(F64x2) |a, b| a * b;
    F32x16Add = f32x16_add: zip(F32x16) |a, b| a + b;
    F32x16Mul = f32x16_mul: zip(F32x16) |a, b| a * b;
    F64x8Add = f64x8_add: zip(F64x8) |a, b| a + b;
    F64x8Mul = f64x8_mul: zip(F64x8) |a, b| a * b;
    I32x16Add = i32x16_add: zip(I32x16) i32::wrapping_add;
    I32x16Mul = i32x16_mul: zip(I32x16) i32::wrapping_mul;
    I64x8Add = i64x8_add: zip(I64x8) i64::wrapping_add;
    I64x8Mul = i64x8_mul: zip(I64x8) i64::wrapping_mul;
    F32x16Fma = f32x16_fma: fused(F32x16) ::libm::fmaf;
    F64x8Fma = f64x8_fma: fused(F64x8) ::libm::fma;
    F32x16Sub = f32x16_sub: zip(F32x16) |a, b| a - b;
    F32x16Div = f32x16_div: zip(F32x16) |a, b| a / b;
    F32x16Abs = f32x16_abs: map(F32x16) f32::abs;
    F32x16Lt = f32x16_lt: compare(F32x16 => I32x16) |a, b| a < b;
    F32x16Ne = f32x16_ne: compare(F32x16 => I32x16) |a, b| a != b;
    F32x16Bitselect = f32x16_bitselect: bitselect(F32x16: I32x16);
    F32x16LoadPartial = f32x16_load_partial: load(F32x16: f32);
    F32x16StorePartial = f32x16_store_partial: store(F32x16: f32);
    F64x8LoadPartial = f64x8_load_partial: load(F64x8: f64);
    F64x8StorePartial = f64x8_store_partial: store(F64x8: f64);
    I32x16LoadPartial = i32x16_load_partial: load(I32x16: i32);
    I32x16StorePartial = i32x16_store_partial: store(I32x16: i32);
    I64x8LoadPartial = i64x8_load_partial: load(I64x8: i64);
    I64x8StorePartial = i64x8_store_partial: store(I64x8: i64);
    F64x2Div = f64x2_div: zip(F64x2) |a, b| a / b;
    F64x2Min = f64x2_min: zip(F64x2) f64::minimum;
    F64x2Max = f64x2_max: zip(F64x2) f64::maximum;
    F64x2Pmin = f64x2_pmin: zip(F64x2) |a, b| if b < a { b } else { a };
    F64x2Pmax = f64x2_pmax: zip(F64x2) |a, b| if a < b { b } else { a };
    I32x4TruncSatF32x4S = i32x4_trunc_sat_f32x4_s:
        map(F32x4 => I32x4) |a: f32| a as i32;
    I32x4TruncSatF32x4U = i32x4_trunc_sat_f32x4_u:
        map(F32x4 => U32x4) |a: f32| a as u32;
    F32x4ConvertI32x4S = f32x4_convert_i32x4_s:
        map(I32x4 => F32x4) |a: i32| a as f32;
    F32x4ConvertI32x4U = f32x4_convert_i32x4_u:
        map(U32x4 => F32x4) |a: u32| a as f32;
    I32x4TruncSatF64x2SZero = i32x4_trunc_sat_f64x2_s_zero:
        zero(F64x2 => I32x4) |&a: &f64| a as i32;
    I32x4TruncSatF64x2UZero = i32x4_trunc_sat_f64x2_u_zero:
        zero(F64x2 => U32x4) |&a: &f64| a as u32;
    F64x2ConvertLowI32x4S = f64x2_convert_low_i32x4_s: extend(I32x4 => F64x2) 0;
    F64x2ConvertLowI32x4U = f64x2_convert_low_i32x4_u: extend(U32x4 => F64x2) 0;
    F32x4DemoteF64x2Zero = f32x4_demote_f64x2_zero:
        zero(F64x2 => F32x4) |&a: &f64| a as f32;
    F64x2PromoteLowF32x4 = f64x2_promote_low_f32x4: extend(F32x4 => F64x2) 0;
    MapF32 = map_f32: elements(f32);
    MapF64 = map_f64: elements(f64);
    ZipF32 = zip_f32: pairs(f32);
    ZipF64 = zip_f64: pairs(f64);
    ReduceF32 = reduce_f32: fold(f32);
    ReduceF64 = reduce_f64: fold(f64);
    GatherU32 = gather_u32: gather(u32);
    GatherSumU32 = gather_sum_u32: summed(u32);
    I8x64EqMask = i8x64_eq_mask: mask(u8: u64) |a, b| a == b;
    I8x64NeMask = i8x64_ne_mask: masks(u8: u64) |a, b| a != b;
    U32x16Gather = u32x16_gather: lookup(U32x16: u32);
}

/// Writes into each element of `to` `f` over the element of `from` at its
/// place: from [`consts::BLOCK`] to [`consts::SHORT`] elements in the block
/// from the first element on and the block that ends on the last, each read
/// whole before its first write; fewer than 4 elements one by one, else in
/// runs of 16 elements, then in runs of 4, then one by one.
#[inline(always)]
fn map<T: Copy>(to: &mut [T], from: &[T], f: impl Fn(T) -> T) {
    let count = to.len().min(from.len());
    let (to, from) = (&mut to[..count], &from[..count]);
    if (consts::BLOCK..=consts::SHORT).contains(&count) {
        let head = from.first_chunk::<{ consts::BLOCK }>();
        if let (Some(to), Some(run)) = (to.first_chunk_mut(), head) {
            *to = run.map(&f);
        }
        let tail = from.last_chunk::<{ consts::BLOCK }>();
        if count > consts::BLOCK
            && let (Some(to), Some(run)) = (to.last_chunk_mut(), tail)
        {
            *to = run.map(&f);
        }
        return;
    }
    if count < 4 {
        for (to, &x) in to.iter_mut().zip(from) {
            *to = f(x);
        }
        return;
    }
    let (wide, to) = to.as_chunks_mut::<16>();
    let (runs, from) = from.as_chunks::<16>();
    for (to, run) in wide.iter_mut().zip(runs) {
        *to = run.map(&f);
    }
    let (narrow, to) = to.as_chunks_mut::<4>();
    let (runs, from) = from.as_chunks::<4>();
    for (to, run) in narrow.iter_mut().zip(runs) {
        *to = run.map(&f);
    }
    for (to, &x) in to.iter_mut().zip(from) {
        *to = f(x);
    }
}

/// Answers in each lane `f` over the lanes of `a` and `b`.
fn zip<T: Copy, R, const N: usize>(
    a: [T; N],
    b: [T; N],
    f: impl Fn(T, T) -> R,
) -> [R; N] {
    array::from_fn(|k| f(a[k], b[k]))
}

/// Answers the product of `a` and `b`, each widened to `W`.
fn product<T: Into<W>, W: Mul<Output = W>>(a: T, b: T) -> W {
    a.into() * b.into()
}

/// Answers the sum of `a` and `b`, each widened to `W`.
fn sum<T: Into<W>, W: Add<Output = W>>(a: T, b: T) -> W {
    a.into() + b.into()
}
