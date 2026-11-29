//! The low functions of this set: every `extern "polyasm" fn` of the
//! namespace [`NAMESPACE`](crate::consts::NAMESPACE) and the bodies it
//! runs.

use ::core::{
    array,
    f32::{consts::FRAC_1_SQRT_2, math as binary32},
    mem::size_of,
    str::FromStr,
};

use ::polyasm_plugin_math as math;
use ::polyasm_plugin_matrix as matrix;
use ::polyasm_plugin_transfer::{self as transfer, Descriptor, consts::AXES};
use ::polyasm_plugin_vector::{self as vector, U32x4, U64x2};

use crate::consts::{
    E2M1, E2M1_BITS, E2M1_MASK, E8M0_BIAS, E8M0_NAN, MXFP4_BLOCK, OUTSIDE,
    WINDOW_AXES,
};
use crate::{Bf16, Fill};

/// The geometry of one window over up to
/// [`WINDOW_AXES`](crate::consts::WINDOW_AXES) spatial axes, the last axis
/// the innermost, each axis out of use of extent 1, stride 1 and padding 0.
#[derive(Copy, Debug)]
#[derive_const(Clone, PartialEq, Eq)]
pub struct Window {
    /// The extent of the input along each axis.
    pub input: [usize; WINDOW_AXES],
    /// The extent of the output along each axis.
    pub output: [usize; WINDOW_AXES],
    /// The extent of the kernel along each axis.
    pub kernel: [usize; WINDOW_AXES],
    /// The step of the window along each axis.
    pub stride: [usize; WINDOW_AXES],
    /// The padding ahead of the input along each axis.
    pub padding: [usize; WINDOW_AXES],
    /// The step between two kernel positions along each axis.
    pub dilation: [usize; WINDOW_AXES],
}

/// Answers the binary32 value of binary16 bits, exactly, NaN payloads kept.
#[inline(always)]
fn from_half(bits: u16) -> f32 {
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

/// Answers the nearest binary16 bits of `value`, ties to even; every NaN the
/// quiet NaN of its sign.
#[inline(always)]
fn half(value: f32) -> u16 {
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

/// Answers the nearest BF16 bits of `value`, ties to even; every NaN the one
/// quiet NaN `0x7fc0`.
#[inline(always)]
fn brain(value: f32) -> u16 {
    if value.is_nan() {
        return 0x7fc0;
    }
    let bits = value.to_bits();
    let bias = ((bits >> 16) & 1) + 0x7fff;
    (bits.wrapping_add(bias) >> 16) as u16
}

/// Answers the binary32 value of E4M3FN bits, exactly: no infinity,
/// `S.1111.111` NaN.
#[inline(always)]
fn from_e4m3(bits: u8) -> f32 {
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

/// Answers the nearest E4M3FN bits of `value`, ties to even; a magnitude at or
/// past 480 and every NaN NaN.
#[inline(always)]
fn e4m3(value: f32) -> u8 {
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

/// Answers the nearest E5M2 bits of `value`, ties to even.
#[inline(always)]
fn e5m2(value: f32) -> u8 {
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

/// Answers the nearest E2M1 code of `value`, ties to the even code, held at
/// six; NaN code zero.
#[inline(always)]
fn e2m1(value: f32) -> u8 {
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

/// Answers the power of two of E8M0 bits, `0xff` NaN.
#[inline(always)]
fn from_e8m0(bits: u8) -> f64 {
    if bits == 0xff {
        f64::NAN
    } else {
        f64::from_bits((u64::from(bits) + 1023 - 127) << 52)
    }
}

/// Answers the E8M0 bits of `value`: its binary exponent held in `-127..=127`;
/// NaN, zero and negative values `0xff`.
#[inline(always)]
fn e8m0(value: f64) -> u8 {
    if value.is_nan() || value <= 0.0 {
        0xff
    } else {
        let field = ((value.to_bits() >> 52) & 0x7ff) as i64 - 1023 + 127;
        field.clamp(0, 254) as u8
    }
}

/// Answers the binary32 value of E5M2 bits, exactly: the upper byte of the
/// binary16 bits of the value.
#[inline(always)]
fn from_e5m2(bits: u8) -> f32 {
    self::from_half(u16::from(bits) << 8)
}

/// Answers the value of an E2M1 code, its sign bit the fourth.
#[inline(always)]
fn from_e2m1(code: u8) -> f32 {
    E2M1[usize::from(code & 0x0f)]
}

/// Answers the low eight bits of `value`.
#[inline(always)]
fn low_i8(value: i32) -> i8 {
    value as i8
}

/// Answers the low sixteen bits of `value`.
#[inline(always)]
fn low_i16(value: i32) -> i16 {
    value as i16
}

/// Writes the first lanes of `a` into the elements of `to`, as many as `to`
/// holds up to the lanes of `a`.
#[inline(always)]
fn store<T: Copy, const N: usize>(to: &mut [T], a: [T; N]) {
    for (to, x) in to.iter_mut().zip(a) {
        *to = x;
    }
}

/// Answers the elements of `from` from `start` on, none past its end.
#[inline(always)]
fn past<T>(from: &[T], start: usize) -> &[T] {
    from.get(start..).unwrap_or(&[])
}

/// Answers the four 32-bit lanes of `a` as the two 64-bit lanes of the same
/// bits.
#[inline(always)]
fn words(a: U32x4) -> U64x2 {
    [
        u64::from(a[0]) | (u64::from(a[1]) << 32),
        u64::from(a[2]) | (u64::from(a[3]) << 32),
    ]
}

/// Answers the two 64-bit lanes of `a` as the four 32-bit lanes of the same
/// bits.
#[inline(always)]
fn halves(a: U64x2) -> U32x4 {
    [
        a[0] as u32,
        (a[0] >> 32) as u32,
        a[1] as u32,
        (a[1] >> 32) as u32,
    ]
}

/// Answers the loop axes of a strided copy: `first` and `second` on the
/// first two axes and `rest` on each axis past them.
#[inline(always)]
fn axes(first: usize, second: usize, rest: usize) -> [usize; AXES] {
    let mut axes = [rest; AXES];
    axes[0] = first;
    axes[1] = second;
    axes
}

/// Answers the first eight elements of `from`, each within the range of a
/// 16-bit integer, through the saturating narrow of the vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn narrow_eight(from: &[i32]) -> vector::I16x8 {
    vector::Narrow::<{ vector::Name::I16x8NarrowI32x4S }>::narrow(
        <[i32] as Fill>::fill(from, 0),
        <[i32] as Fill>::fill(self::past(from, 4), 0),
    )
}

/// Answers the first sixteen elements of `from`, each within the range of an
/// 8-bit integer, through two saturating narrows of the vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn narrow_sixteen(from: &[i32]) -> vector::I8x16 {
    vector::Narrow::<{ vector::Name::I8x16NarrowI16x8S }>::narrow(
        self::narrow_eight(from),
        self::narrow_eight(self::past(from, 8)),
    )
}

/// Answers the first four elements of `from`, each sign-extended to 32 bits,
/// through two extensions of the vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn widen_bytes(from: &[i8]) -> vector::I32x4 {
    vector::Extend::<{ vector::Name::I32x4ExtendLowI16x8S }>::extend(
        vector::Extend::<{ vector::Name::I16x8ExtendLowI8x16S }>::extend(
            <[i8] as Fill>::fill(from, 0),
        ),
    )
}

/// Answers the first four elements of `from`, each sign-extended to 32 bits,
/// through one extension of the vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn widen_halves(from: &[i16]) -> vector::I32x4 {
    vector::Extend::<{ vector::Name::I32x4ExtendLowI16x8S }>::extend(
        <[i16] as Fill>::fill(from, 0),
    )
}

/// Answers the bitwise and of `a` and `b` through the 128-bit and of the
/// vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn and_lanes(a: U32x4, b: U32x4) -> U32x4 {
    self::halves(vector::Zip::<{ vector::Name::V128And }>::zip(
        self::words(a),
        self::words(b),
    ))
}

/// Answers the bitwise or of `a` and `b` through the 128-bit or of the
/// vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn or_lanes(a: U32x4, b: U32x4) -> U32x4 {
    self::halves(vector::Zip::<{ vector::Name::V128Or }>::zip(
        self::words(a),
        self::words(b),
    ))
}

/// Answers the bitwise exclusive or of `a` and `b` through the 128-bit
/// exclusive or of the vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn xor_lanes(a: U32x4, b: U32x4) -> U32x4 {
    self::halves(vector::Zip::<{ vector::Name::V128Xor }>::zip(
        self::words(a),
        self::words(b),
    ))
}

/// Answers each lane of `a` shifted left by `count` modulo 32 through the
/// left shift of the vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn shl_lanes(a: U32x4, count: u32) -> U32x4 {
    vector::Shift::<{ vector::Name::I32x4Shl }>::shift(
        a.map(u32::cast_signed),
        count,
    )
    .map(i32::cast_unsigned)
}

/// Answers the maximum of `row` through the maximum fold of the vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn row_max_f32(row: &[f32]) -> f32 {
    vector::Fold::<{ vector::Name::ReduceF32Max }>::fold(f32::NEG_INFINITY, row)
}

/// Answers the minimum of `row` through the minimum fold of the vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn row_min_f32(row: &[f32]) -> f32 {
    vector::Fold::<{ vector::Name::ReduceF32Min }>::fold(f32::INFINITY, row)
}

/// Answers the mean of `row`: the exact sum of the matrix set over the count
/// of its elements, NaN for an empty row.
#[cfg(not(bootstrap))]
#[inline(always)]
fn row_mean_f32(row: &[f32]) -> f32 {
    <f32 as matrix::Sum<{ ::polyasm_plugin_math::Tolerance::Exact }>>::sum(row)
        / row.len() as f32
}

/// Answers the mean of `row`: the wrapping sum of the matrix set over the
/// count of its elements, toward zero, 0 for an empty row.
#[cfg(not(bootstrap))]
#[inline(always)]
fn row_mean_i32(row: &[i32]) -> i32 {
    <i32 as matrix::Sum<{ ::polyasm_plugin_math::Tolerance::Exact }>>::sum(row)
        .checked_div(row.len() as i32)
        .unwrap_or(0)
}

/// Answers `a` in each lane where `c` differs from zero and `b` elsewhere:
/// the mask of the compare of the vector set, then `b ^ (mask & (a ^ b))`
/// through its 128-bit logic.
#[cfg(not(bootstrap))]
#[inline(always)]
fn selected(
    c: vector::F32x4,
    a: vector::F32x4,
    b: vector::F32x4,
) -> vector::F32x4 {
    let mask =
        vector::Compare::<{ vector::Name::F32x4Ne }>::compare(c, [0.0; 4])
            .map(i32::cast_unsigned);
    let a = a.map(f32::to_bits);
    let b = b.map(f32::to_bits);
    self::xor_lanes(b, self::and_lanes(mask, self::xor_lanes(a, b)))
        .map(f32::from_bits)
}

/// Answers `a · cos + b · sin`, each product and the sum through the vector
/// set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn rotated(
    a: vector::F32x4,
    b: vector::F32x4,
    cos: vector::F32x4,
    sin: vector::F32x4,
) -> vector::F32x4 {
    vector::Zip::<{ vector::Name::F32x4Add }>::zip(
        vector::Zip::<{ vector::Name::F32x4Mul }>::zip(a, cos),
        vector::Zip::<{ vector::Name::F32x4Mul }>::zip(b, sin),
    )
}

/// Answers `gate · sigmoid(gate)` through the sigmoid of the function set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn silu(gate: f32) -> f32 {
    <f32 as math::Elementary<{ ::polyasm_plugin_math::Tolerance::Exact }>>::sigmoid(gate) * gate
}

/// Answers `((erf(gate / √2) + 1) · gate) / 2` through the error function of
/// the function set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn gelu(gate: f32) -> f32 {
    ((<f32 as math::Elementary<
        { ::polyasm_plugin_math::Tolerance::Exact },
    >>::erf(gate * FRAC_1_SQRT_2)
        + 1.0)
        * gate)
        / 2.0
}

/// Answers the larger of `gate` and zero.
#[inline(always)]
fn relu(gate: f32) -> f32 {
    gate.max(0.0)
}

/// Answers `a + b`.
#[inline(always)]
fn plus(a: f32, b: f32) -> f32 {
    a + b
}

/// Answers `a · b`.
#[inline(always)]
fn times(a: f32, b: f32) -> f32 {
    a * b
}

/// Answers the fold `sum` of a window as it stands.
#[inline(always)]
fn kept(sum: f32, _inside: usize, _volume: usize) -> f32 {
    sum
}

/// Answers the fold `sum` of a window over the count `inside` of its
/// positions within the input.
#[inline(always)]
fn inside_mean(sum: f32, inside: usize, _volume: usize) -> f32 {
    sum / inside as f32
}

/// Answers the fold `sum` of a window over the count `volume` of all its
/// positions.
#[inline(always)]
fn volume_mean(sum: f32, _inside: usize, volume: usize) -> f32 {
    sum / volume as f32
}

/// Answers whether `a` lies above `b`.
#[inline(always)]
fn above(a: f32, b: f32) -> bool {
    a > b
}

/// Answers whether `a` lies below `b`.
#[inline(always)]
fn below(a: f32, b: f32) -> bool {
    a < b
}

/// Answers the minimum of `row`, four lanes at a time through the minimum of
/// the vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn row_min_i32(row: &[i32]) -> i32 {
    let mut least = [i32::MAX; 4];
    for chunk in row.chunks(4) {
        least = vector::Zip::<{ vector::Name::I32x4MinS }>::zip(
            least,
            <[i32] as Fill>::fill(chunk, i32::MAX),
        );
    }
    least.into_iter().fold(i32::MAX, Ord::min)
}

/// Answers the maximum of `row`, four lanes at a time through the maximum of
/// the vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn row_max_i32(row: &[i32]) -> i32 {
    let mut most = [i32::MIN; 4];
    for chunk in row.chunks(4) {
        most = vector::Zip::<{ vector::Name::I32x4MaxS }>::zip(
            most,
            <[i32] as Fill>::fill(chunk, i32::MIN),
        );
    }
    most.into_iter().fold(i32::MIN, Ord::max)
}

/// Declares the functions of this set, each with the rule of its body, its
/// types and its operation: the variants of [`Name`] and the
/// `extern "polyasm" fn` of each.
macro_rules! lane {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr),*;)+) => {
        /// One function of this set.
        #[derive(Copy, Debug)]
        #[derive_const(Clone, PartialEq, Eq)]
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

        $(#[cfg(not(bootstrap))] lane!(@$rule $types $name $($op),*);)+
    };
    (@upper ($t:ty) $name:ident) => {
        /// Answers the binary32 value whose upper half the bits of one lane
        /// hold, its lower half zero: every BF16 value, NaN payloads too.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(bits: $t) -> f32 {
            f32::from_bits(u32::from(bits) << 16)
        }
    };
    (@scalar ($from:ty => $to:ty) $name:ident $op:expr) => {
        /// Answers the conversion of its name of one value.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(value: $from) -> $to {
            ($op)(value)
        }
    };
    (@bounded ($t:ty: $largest:ident) $name:ident $op:expr) => {
        /// Answers the bits the narrowing of its form answers for `value`
        /// held within its largest finite magnitude, NaN kept.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(value: f32) -> $t {
            $op(value.clamp(-crate::consts::$largest, crate::consts::$largest))
        }
    };
    (@saturate ($t:ty) $name:ident) => {
        /// Answers `value` within the range of its narrow integer.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(value: i32) -> $t {
            value.clamp(<$t>::MIN.into(), <$t>::MAX.into()) as $t
        }
    };
    (@run ($from:ty => $to:ty) $name:ident $op:expr) => {
        /// Writes into each element of `to` the function of one lane of the
        /// element of `from` at its place.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            from: &[$from],
            to: &mut [$to],
        ) {
            for (to, &from) in to.iter_mut().zip(from) {
                *to = $op(from);
            }
        }
    };
    (@vectors ($from:ty => $to:ty: $v:ty) $name:ident $op:expr) => {
        /// Writes into each element of `to` the function of the element of
        /// `from` at its place, one vector of `$v` of the vector set at a
        /// time.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            from: &[$from],
            to: &mut [$to],
        ) {
            let length = to.len().min(from.len());
            let lanes = size_of::<$v>() / size_of::<$to>();
            for (to, from) in
                to[..length].chunks_mut(lanes).zip(from.chunks(lanes))
            {
                self::store(to, ($op)(from));
            }
        }
    };
    (@zip ($t:ty: $v:ty) $name:ident $op:expr) => {
        /// Writes into each element of `y` the operation of the elements of
        /// `a` and `b` at its place, one vector of `$v` of the vector set at
        /// a time.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: &[$t],
            b: &[$t],
            y: &mut [$t],
        ) {
            let length = y.len().min(a.len()).min(b.len());
            let lanes = size_of::<$v>() / size_of::<$t>();
            for ((y, a), b) in y[..length]
                .chunks_mut(lanes)
                .zip(a.chunks(lanes))
                .zip(b.chunks(lanes))
            {
                let a: $v = <[$t] as Fill>::fill(a, <$t>::default());
                let b: $v = <[$t] as Fill>::fill(b, <$t>::default());
                self::store(y, ($op)(a, b));
            }
        }
    };
    (@shift ($t:ty: $v:ty) $name:ident $op:expr) => {
        /// Writes into each element of `y` the element of `a` at its place
        /// shifted by `shift` modulo the lane bits, one vector of `$v` of the
        /// vector set at a time.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: &[$t],
            shift: u32,
            y: &mut [$t],
        ) {
            let length = y.len().min(a.len());
            let lanes = size_of::<$v>() / size_of::<$t>();
            for (y, a) in y[..length].chunks_mut(lanes).zip(a.chunks(lanes)) {
                let a: $v = <[$t] as Fill>::fill(a, <$t>::default());
                self::store(y, ($op)(a, shift));
            }
        }
    };
    (@scale ($t:ty: $v:ty) $name:ident $op:expr) => {
        /// Writes into each element of `y` the element of `a` at its place
        /// times `alpha`, one vector of `$v` of the vector set at a time.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            alpha: $t,
            a: &[$t],
            y: &mut [$t],
        ) {
            let length = y.len().min(a.len());
            let lanes = size_of::<$v>() / size_of::<$t>();
            let alpha: $v = <[$t] as Fill>::fill(&[], alpha);
            for (y, a) in y[..length].chunks_mut(lanes).zip(a.chunks(lanes)) {
                let a: $v = <[$t] as Fill>::fill(a, <$t>::default());
                self::store(y, ($op)(alpha, a));
            }
        }
    };
    (@rows ($t:ty) $name:ident $op:expr) => {
        /// Writes into each element of `y` the fold of the row of `columns`
        /// elements of `a` at its place, the rows one after another.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            columns: usize,
            a: &[$t],
            y: &mut [$t],
        ) {
            for (index, y) in y.iter_mut().enumerate() {
                *y = ($op)(&a[index * columns..][..columns]);
            }
        }
    };
    (@rows_map ($t:ty) $name:ident $op:expr) => {
        /// Writes into each row of `columns` elements of `y` the map of the
        /// row of `x` at its place, the rows one after another.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            columns: usize,
            x: &[$t],
            y: &mut [$t],
        ) {
            let rows = y.len().min(x.len()).checked_div(columns).unwrap_or(0);
            for index in 0..rows {
                let at = index * columns;
                ($op)(&mut y[at..][..columns], &x[at..][..columns]);
            }
        }
    };
    (@select ($t:ty: $v:ty) $name:ident) => {
        /// Writes into each element of `y` the element of `a` at its place
        /// where the element of `c` there differs from zero and the element of
        /// `b` elsewhere, one vector of `$v` of the vector set at a time.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            c: &[$t],
            a: &[$t],
            b: &[$t],
            y: &mut [$t],
        ) {
            let length = y.len().min(c.len()).min(a.len()).min(b.len());
            let lanes = size_of::<$v>() / size_of::<$t>();
            for start in (0..length).step_by(lanes) {
                let c: $v = <[$t] as Fill>::fill(&c[start..length], <$t>::default());
                let a: $v = <[$t] as Fill>::fill(&a[start..length], <$t>::default());
                let b: $v = <[$t] as Fill>::fill(&b[start..length], <$t>::default());
                self::store(&mut y[start..length], self::selected(c, a, b));
            }
        }
    };
    (@rotate ($t:ty: $v:ty) $name:ident) => {
        /// Writes into each row of `columns` elements of `y` the rotation of
        /// the split-half pairs of the first `rotary` elements of the row of
        /// `x` at its place by the angles of the rows of `cos` and `sin`
        /// `stride` elements apart (0 for one row every row shares): element
        /// `i` of the first half takes `x[i] · cos[i] + x[i + h] · (−sin[i])`
        /// and element `i + h` takes `x[i + h] · cos[i] + x[i] · sin[i]`, `h`
        /// half of `rotary`; the elements past `rotary` are copied.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            columns: usize,
            rotary: usize,
            stride: usize,
            x: &[$t],
            cos: &[$t],
            sin: &[$t],
            y: &mut [$t],
        ) {
            let half = rotary / 2;
            let lanes = size_of::<$v>() / size_of::<$t>();
            for row in 0..x.len().min(y.len()) / columns {
                let x = &x[row * columns..][..columns];
                let y = &mut y[row * columns..][..columns];
                let cos = &cos[row * stride..][..half];
                let sin = &sin[row * stride..][..half];
                for start in (0..half).step_by(lanes) {
                    let left: $v = <[$t] as Fill>::fill(&x[start..half], <$t>::default());
                    let right: $v =
                        <[$t] as Fill>::fill(&x[half + start..rotary], <$t>::default());
                    let cos: $v = <[$t] as Fill>::fill(&cos[start..], <$t>::default());
                    let sin: $v = <[$t] as Fill>::fill(&sin[start..], <$t>::default());
                    let negated = vector::Map::<{ vector::Name::F32x4Neg }>::map(sin);
                    self::store(&mut y[start..half], self::rotated(left, right, cos, negated));
                    self::store(&mut y[half + start..rotary], self::rotated(right, left, cos, sin));
                }
                y[rotary..].copy_from_slice(&x[rotary..]);
            }
        }
    };
    (@within ($($argument:ident: $ty:ty),* $(,)?) $name:ident $exact:expr) => {
        /// Answers what `$exact` answers, within the relative bound class its
        /// name carries of that exact answer
        /// ([`MILLI`](::polyasm_plugin_math::MILLI) or
        /// [`MICRO`](::polyasm_plugin_math::MICRO)): a machine answers by any
        /// means that keeps that bound, and the fallback answers exactly
        /// through `$exact`.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}($($argument: $ty),*) {
            ($exact)($($argument),*)
        }
    };
    (@gated ($t:ty) $name:ident $op:expr) => {
        /// Writes into each element of `y` the activation of the element of
        /// `g` at its place times the element of `u` there.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            g: &[$t],
            u: &[$t],
            y: &mut [$t],
        ) {
            for index in 0..y.len().min(g.len()).min(u.len()) {
                y[index] = ($op)(g[index]) * u[index];
            }
        }
    };
    (@clamped ($t:ty) $name:ident) => {
        /// Writes into each element of `y` the clamped SwiGLU of the elements
        /// of `g` and `u` at its place: the gate held at or below `limit`,
        /// the up element held within `−limit..=limit` plus one, and the gate
        /// times the sigmoid of `alpha` times the gate, times the up element.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            alpha: $t,
            limit: $t,
            g: &[$t],
            u: &[$t],
            y: &mut [$t],
        ) {
            for index in 0..y.len().min(g.len()).min(u.len()) {
                let gate = g[index].min(limit);
                let up = u[index].max(-limit).min(limit) + 1.0;
                let activation =
                    <$t as math::Elementary<{ ::polyasm_plugin_math::Tolerance::Exact }>>::sigmoid(alpha * gate) * gate;
                y[index] = activation * up;
            }
        }
    };
    (@norm ($t:ty: $v:ty) $name:ident) => {
        /// Writes into each row of `columns` elements of `y` the row of `x`
        /// at its place times the reciprocal root of the mean of its squares
        /// plus `epsilon`, times the element of `gain` at its column: the
        /// squares summed through the dot product of the matrix set, the row
        /// scaled through [`crate::Scale`], the gain through the vector set.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            epsilon: $t,
            columns: usize,
            x: &[$t],
            gain: &[$t],
            y: &mut [$t],
        ) {
            let lanes = size_of::<$v>() / size_of::<$t>();
            for row in 0..x.len().min(y.len()) / columns {
                let x = &x[row * columns..][..columns];
                let y = &mut y[row * columns..][..columns];
                let square = <$t as matrix::Dot<{ ::polyasm_plugin_math::Tolerance::Exact }>>::dot(x, x);
                let root = 1.0 / binary32::sqrt(square / columns as $t + epsilon);
                <$t as crate::Scale>::scale(root, x, y);
                for start in (0..columns).step_by(lanes) {
                    let scaled: $v = <[$t] as Fill>::fill(&y[start..], <$t>::default());
                    let gain: $v = <[$t] as Fill>::fill(&gain[start..columns], <$t>::default());
                    self::store(
                        &mut y[start..],
                        vector::Zip::<{ vector::Name::F32x4Mul }>::zip(scaled, gain),
                    );
                }
            }
        }
    };
    (@norm_offset ($t:ty: $v:ty) $name:ident) => {
        /// Writes into each row of `columns` elements of `y` the row of `x`
        /// at its place times the reciprocal root of the mean of its squares
        /// plus `epsilon`, times one plus the element of `gain` at its column:
        /// the squares summed through the dot product of the matrix set, the
        /// row scaled through [`crate::Scale`], the gain plus one and its
        /// product through the vector set.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            epsilon: $t,
            columns: usize,
            x: &[$t],
            gain: &[$t],
            y: &mut [$t],
        ) {
            let lanes = size_of::<$v>() / size_of::<$t>();
            let one: $v = <[$t] as Fill>::fill(&[], 1.0);
            for row in 0..x.len().min(y.len()) / columns {
                let x = &x[row * columns..][..columns];
                let y = &mut y[row * columns..][..columns];
                let square = <$t as matrix::Dot<{ ::polyasm_plugin_math::Tolerance::Exact }>>::dot(x, x);
                let root = 1.0 / binary32::sqrt(square / columns as $t + epsilon);
                <$t as crate::Scale>::scale(root, x, y);
                for start in (0..columns).step_by(lanes) {
                    let scaled: $v = <[$t] as Fill>::fill(&y[start..], <$t>::default());
                    let gain: $v = <[$t] as Fill>::fill(&gain[start..columns], <$t>::default());
                    let gain = vector::Zip::<{ vector::Name::F32x4Add }>::zip(gain, one);
                    self::store(
                        &mut y[start..],
                        vector::Zip::<{ vector::Name::F32x4Mul }>::zip(scaled, gain),
                    );
                }
            }
        }
    };
    (@layer ($t:ty: $v:ty) $name:ident) => {
        /// Writes into each row of `columns` elements of `y` the row of `x`
        /// at its place less its mean, times the reciprocal root of the mean
        /// square of that centred row plus `epsilon`, times the element of
        /// `gain` at its column, plus the element of `shift` at its column:
        /// the mean through [`crate::Rows`], the squares summed through
        /// the dot product of the matrix set, every lane step through the
        /// vector set.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            epsilon: $t,
            columns: usize,
            x: &[$t],
            gain: &[$t],
            shift: &[$t],
            y: &mut [$t],
        ) {
            let lanes = size_of::<$v>() / size_of::<$t>();
            for row in 0..x.len().min(y.len()) / columns {
                let x = &x[row * columns..][..columns];
                let y = &mut y[row * columns..][..columns];
                let mut sum = [<$t>::default()];
                <$t as crate::Rows<{ ::polyasm_plugin_math::Tolerance::Exact }>>::rows_sum(columns, x, &mut sum);
                let mean = sum[0] / columns as $t;
                let mean: $v = vector::Splat::<{ vector::Name::F32x4Splat }>::splat(mean);
                for start in (0..columns).step_by(lanes) {
                    let element: $v = <[$t] as Fill>::fill(&x[start..], <$t>::default());
                    self::store(
                        &mut y[start..],
                        vector::Zip::<{ vector::Name::F32x4Sub }>::zip(element, mean),
                    );
                }
                let square = <$t as matrix::Dot<{ ::polyasm_plugin_math::Tolerance::Exact }>>::dot(y, y);
                let root = 1.0 / binary32::sqrt(square / columns as $t + epsilon);
                let root: $v = vector::Splat::<{ vector::Name::F32x4Splat }>::splat(root);
                for start in (0..columns).step_by(lanes) {
                    let centred: $v = <[$t] as Fill>::fill(&y[start..], <$t>::default());
                    let gain: $v = <[$t] as Fill>::fill(&gain[start..columns], <$t>::default());
                    let shift: $v = <[$t] as Fill>::fill(&shift[start..columns], <$t>::default());
                    let scaled = vector::Zip::<{ vector::Name::F32x4Mul }>::zip(centred, root);
                    let gained = vector::Zip::<{ vector::Name::F32x4Mul }>::zip(scaled, gain);
                    self::store(
                        &mut y[start..],
                        vector::Zip::<{ vector::Name::F32x4Add }>::zip(gained, shift),
                    );
                }
            }
        }
    };
    (@residual ($t:ty: $v:ty) $name:ident $op:expr) => {
        /// Adds into each element of `x` the element of `residual` at its
        /// place through the vector set, then writes into each row of
        /// `columns` elements of `y` the normalization `op` of that sum by
        /// `epsilon` and `gain`.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            epsilon: $t,
            columns: usize,
            x: &mut [$t],
            residual: &[$t],
            gain: &[$t],
            y: &mut [$t],
        ) {
            let lanes = size_of::<$v>() / size_of::<$t>();
            let length = x.len().min(residual.len());
            for start in (0..length).step_by(lanes) {
                let a: $v = <[$t] as Fill>::fill(&x[start..length], <$t>::default());
                let b: $v = <[$t] as Fill>::fill(&residual[start..length], <$t>::default());
                self::store(
                    &mut x[start..length],
                    vector::Zip::<{ vector::Name::F32x4Add }>::zip(a, b),
                );
            }
            ($op)(epsilon, columns, x, gain, y)
        }
    };
    (@quantize ($t:ty => $to:ty) $name:ident) => {
        /// Writes into each element of `codes` the element of `x` at its
        /// place over the scale of its row of `columns` elements, the scales
        /// `stride` elements apart (0 for one scale every row shares), held
        /// within the codes and rounded to the nearest code, half away from
        /// zero.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            columns: usize,
            stride: usize,
            x: &[$t],
            scales: &[$t],
            codes: &mut [$to],
        ) {
            let least = <$t>::from(<$to>::MIN);
            let most = <$t>::from(<$to>::MAX);
            for index in 0..codes.len().min(x.len()) {
                let scale = scales[index / columns * stride];
                let bounded = (x[index] / scale).max(least).min(most);
                codes[index] = binary32::round(bounded) as $to;
            }
        }
    };
    (@scan ($t:ty) $name:ident $op:expr) => {
        /// Writes into each element of `y` the running fold of the row of
        /// `columns` elements of `x` at its place, from the start of the row
        /// up to that element.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            columns: usize,
            x: &[$t],
            y: &mut [$t],
        ) {
            let length = y.len().min(x.len());
            for start in (0..length).step_by(columns) {
                let mut running = x[start];
                y[start] = running;
                for index in start + 1..length.min(start + columns) {
                    running = ($op)(running, x[index]);
                    y[index] = running;
                }
            }
        }
    };
    (@scan_reverse ($t:ty) $name:ident $op:expr) => {
        /// Writes into each element of `y` the running fold of the row of
        /// `columns` elements of `x` at its place, from the end of the row
        /// back to that element.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            columns: usize,
            x: &[$t],
            y: &mut [$t],
        ) {
            let length = y.len().min(x.len());
            for start in (0..length).step_by(columns) {
                let last = length.min(start + columns) - 1;
                let mut running = x[last];
                y[last] = running;
                for index in (start..last).rev() {
                    running = ($op)(running, x[index]);
                    y[index] = running;
                }
            }
        }
    };
    (@compact ($t:ty) $name:ident) => {
        /// Writes into the elements of `y`, in order, each element of `x`
        /// whose element of `mask` at its place differs from zero, NaN
        /// included, as many as `y` holds, and answers the count of every
        /// such element: the body in the core instructions, since each step
        /// of the composition of the card needs a run of its own and no set
        /// holds an allocator.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            mask: &[$t],
            x: &[$t],
            y: &mut [$t],
        ) -> usize {
            let mut count = 0;
            for index in 0..mask.len().min(x.len()) {
                if mask[index] != 0.0 {
                    if count < y.len() {
                        y[count] = x[index];
                    }
                    count += 1;
                }
            }
            count
        }
    };
    (@positions ($t:ty) $name:ident) => {
        /// Writes into the elements of `y`, in order, the position of each
        /// element of `mask` that differs from zero, NaN included, as many as
        /// `y` holds, and answers the count of every such element.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            mask: &[$t],
            y: &mut [u32],
        ) -> usize {
            let mut count = 0;
            for index in 0..mask.len() {
                if mask[index] != 0.0 {
                    if count < y.len() {
                        y[count] = index as u32;
                    }
                    count += 1;
                }
            }
            count
        }
    };
    (@reach () $name:ident) => {
        /// Answers the offset within an input plane of the position kernel
        /// position `tap` of the window of `window` at output position
        /// `place` reaches, both counted in row order, or
        /// [`OUTSIDE`](crate::consts::OUTSIDE) for a position past the input.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            window: Window,
            place: usize,
            tap: usize,
        ) -> usize {
            let Window {
                input,
                output,
                kernel,
                stride,
                padding,
                dilation,
            } = window;
            let mut at = 0;
            let mut span = 1;
            let mut rest_place = place;
            let mut rest_tap = tap;
            for axis in (0..WINDOW_AXES).rev() {
                let out = rest_place % output[axis];
                let step = rest_tap % kernel[axis];
                rest_place /= output[axis];
                rest_tap /= kernel[axis];
                let reach = out * stride[axis] + step * dilation[axis];
                if reach < padding[axis] || reach - padding[axis] >= input[axis] {
                    return OUTSIDE;
                }
                at += (reach - padding[axis]) * span;
                span *= input[axis];
            }
            at
        }
    };
    (@pool ($t:ty) $name:ident $identity:expr, $combine:expr, $finish:expr) => {
        /// Writes into each element of each of the `channels` output planes
        /// of `y` the fold of the window of `window` over the input plane of
        /// `x` at its place, the kernel positions in order, the positions
        /// past the input left out.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            channels: usize,
            window: Window,
            x: &[$t],
            y: &mut [$t],
        ) {
            let plane = window.input.iter().product::<usize>();
            let places = window.output.iter().product::<usize>();
            let volume = window.kernel.iter().product::<usize>();
            for channel in 0..channels {
                for place in 0..places {
                    let mut fold = $identity;
                    let mut inside = 0;
                    for tap in 0..volume {
                        let at = <Window as crate::Reach>::reach(window, place, tap);
                        if at != OUTSIDE {
                            fold = ($combine)(fold, x[channel * plane + at]);
                            inside += 1;
                        }
                    }
                    y[channel * places + place] = ($finish)(fold, inside, volume);
                }
            }
        }
    };
    (@top ($t:ty) $name:ident $better:expr) => {
        /// Writes into the `k` elements of each row of `values` the `k`
        /// elements of the row of `columns` elements of `x` at its place that
        /// rank first by `$better`, in rank order, and into the row of
        /// `positions` their columns, the first column first among equal
        /// elements; a rank past the elements apart from NaN takes NaN at
        /// column 0.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            k: usize,
            columns: usize,
            x: &[$t],
            values: &mut [$t],
            positions: &mut [u32],
        ) {
            for row in 0..x.len() / columns {
                let x = &x[row * columns..][..columns];
                let mut last = <$t>::NAN;
                let mut column = 0;
                for rank in 0..k {
                    let mut found = false;
                    let mut best = <$t>::NAN;
                    let mut place = 0;
                    for index in 0..columns {
                        let value = x[index];
                        let after = rank == 0
                            || ($better)(last, value)
                            || (value == last && index > column);
                        if after && !value.is_nan() && (!found || ($better)(value, best)) {
                            found = true;
                            best = value;
                            place = index;
                        }
                    }
                    values[row * k + rank] = best;
                    positions[row * k + rank] = place as u32;
                    last = best;
                    column = place;
                }
            }
        }
    };
    (@dequantize ($to:ty) $name:ident $op:expr) => {
        /// Writes into each element of `to` the value of the E2M1 code at its
        /// place in `codes`, two codes a byte, the low code first, times two
        /// to the E8M0 exponent of its block of
        /// [`MXFP4_BLOCK`](crate::consts::MXFP4_BLOCK) codes in `exponents`
        /// less its bias, NaN under the exponent 255, in the form of `$to`:
        /// each code through its table, each power through the math set.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            codes: &[u8],
            exponents: &[u8],
            to: &mut [$to],
        ) {
            for index in 0..to.len().min(2 * codes.len()) {
                let shift = E2M1_BITS * (index % 2) as u32;
                let code = (codes[index / 2] >> shift) & E2M1_MASK;
                let exponent = exponents[index / MXFP4_BLOCK];
                let value = if exponent == E8M0_NAN {
                    f32::NAN
                } else {
                    <f32 as math::Elementary<{ math::Tolerance::Exact }>>::ldexp(
                        E2M1[usize::from(code)],
                        i32::from(exponent) - E8M0_BIAS,
                    )
                };
                to[index] = ($op)(value);
            }
        }
    };
    (@fill ($t:ty: $v:ty) $name:ident) => {
        /// Answers the elements of `from` in the first lanes of one vector of
        /// `$v` of the vector set and `rest` in each lane past them.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(from: &[$t], rest: $t) -> $v {
            array::from_fn(|k| from.get(k).copied().unwrap_or(rest))
        }
    };
    (@transpose ($t:ty) $name:ident) => {
        /// Writes into `y` the transpose of the block of `rows` rows of
        /// `columns` elements of `a`: element `(r, c)` of `a` lands at
        /// `(c, r)`, through one strided copy of the transfer set.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            rows: usize,
            columns: usize,
            a: &[$t],
            y: &mut [$t],
        ) {
            let a = &a[..rows * columns];
            let y = &mut y[..rows * columns];
            let size = size_of::<$t>();
            let descriptor = Descriptor {
                fragment: size,
                extents: self::axes(columns, rows, 1),
                from: self::axes(size, columns * size, 0),
                to: self::axes(rows * size, size, 0),
            };
            // SAFETY: each fragment of the descriptor lies in `a` for the
            // read and in `y` for the write, two slices apart.
            unsafe {
                <u8 as transfer::Transfer>::copy_strided(
                    descriptor,
                    y.as_mut_ptr().cast(),
                    a.as_ptr().cast(),
                );
            }
        }
    };
}

// The mechanism on an RNGD card of every function below: the TUC Start
// command (opcode 16) of the Vector form (unit mask 43) runs one Main image
// of the vector unit, between DMA_W commands (opcode 22) whose direct
// descriptors (256 bytes, mode 0) carry each slice from card memory into
// slice SRAM and the result back, and the Wait command (opcode 17) on that
// Start closes it; the register-file reader converts each lane on fetch
// (fetch conversion at Main +0x0e), the route word sends the flits through
// the units each comment names, and the commit unit casts each lane (VRU
// cast at Main +0x1c2) and writes it (route Commit, 10). A function of one
// value names the units of the run of one element; polytime-machine-npu
// keeps it on this body, since one value costs less on the host than one
// card call. Each comment names the fetch conversion, the unit and the
// commit cast, then the expected result.
lane! {
    // RNGD: fetch conversion 8 (BF16), no unit, commit cast 0 (F32).
    // Expected: the binary32 value of the bits, exact: bits equal.
    WidenBf16 = widen_bf16: upper (u16);
    // RNGD: fetch conversion 0 (F32), no unit, commit cast 0x16 (BF16).
    // Expected: the nearest BF16, ties to even, every NaN 0x7fc0: bits equal.
    NarrowBf16 = narrow_bf16: scalar (f32 => u16) self::brain;
    // RNGD: fetch conversion 0 (F32), no unit, commit cast 0x16 (BF16); the
    // card commits a value past the largest finite BF16 as its infinity, so
    // polytime-machine-npu keeps this form on this body.
    // Expected: the nearest BF16, ties to even, a value past the largest
    // finite magnitude at it: bits equal.
    NarrowBf16Sat = narrow_bf16_sat: bounded (u16: BF16_LARGEST) __narrow_bf16;
    // RNGD: fetch conversion 9 (F16), no unit, commit cast 0 (F32).
    // Expected: the binary32 value of the bits, exact, NaN payloads kept:
    // bits equal.
    WidenF16 = widen_f16: scalar (u16 => f32) self::from_half;
    // RNGD: fetch conversion 0 (F32), no unit, commit cast 0x17 (F16).
    // Expected: the nearest binary16, ties to even, every NaN the quiet NaN
    // of its sign: bits equal.
    NarrowF16 = narrow_f16: scalar (f32 => u16) self::half;
    // RNGD: the commit cast 0x17 (F16) commits a value past 65504 as its
    // infinity, so polytime-machine-npu keeps this form on this body.
    // Expected: the nearest binary16, a value past 65504 at ±65504.
    NarrowF16Sat = narrow_f16_sat: bounded (u16: F16_LARGEST) __narrow_f16;
    // RNGD: fetch conversion 6 (FP8 E4M3), no unit, commit cast 0 (F32).
    // Expected: the binary32 value of the bits, exact: bits equal.
    WidenF8e4m3 = widen_f8e4m3: scalar (u8 => f32) self::from_e4m3;
    // RNGD: the commit cast 0x14 (FP8 E4M3) holds a value past 448 at the
    // largest finite magnitude (narrow_f8e4m3_sat), so polytime-machine-npu
    // keeps this form and its run on this body.
    // Expected: the nearest E4M3, ties to even, NaN at or past 480.
    NarrowF8e4m3 = narrow_f8e4m3: scalar (f32 => u8) self::e4m3;
    // RNGD: fetch conversion 0 (F32), no unit, commit cast 0x14 (FP8 E4M3).
    // Expected: the nearest E4M3, ties to even, a value past 448 at ±448:
    // bits equal.
    NarrowF8e4m3Sat = narrow_f8e4m3_sat: bounded (u8: F8E4M3_LARGEST)
        __narrow_f8e4m3;
    // RNGD: fetch conversion 7 (FP8 E5M2), no unit, commit cast 0 (F32).
    // Expected: the binary32 value of the bits, exact: bits equal.
    WidenF8e5m2 = widen_f8e5m2: scalar (u8 => f32) self::from_e5m2;
    // RNGD: fetch conversion 0 (F32), no unit, commit cast 0x15 (FP8 E5M2).
    // Expected: the nearest E5M2, ties to even: bits equal.
    NarrowF8e5m2 = narrow_f8e5m2: scalar (f32 => u8) self::e5m2;
    // RNGD: the commit cast 0x15 (FP8 E5M2) commits a value past 57344 as its
    // infinity, so polytime-machine-npu keeps this form on this body.
    // Expected: the nearest E5M2, a value past 57344 at ±57344.
    NarrowF8e5m2Sat = narrow_f8e5m2_sat: bounded (u8: F8E5M2_LARGEST)
        __narrow_f8e5m2;
    // RNGD: this body; the card holds no E2M1 cast of one value.
    // Expected: the value of the code: bits equal.
    WidenE2m1 = widen_e2m1: scalar (u8 => f32) self::from_e2m1;
    // RNGD: this body; the card holds no E2M1 cast of one value.
    // Expected: the nearest E2M1 code, ties to the even code, past 6 at ±6,
    // NaN at zero.
    NarrowE2m1 = narrow_e2m1: scalar (f32 => u8) self::e2m1;
    // RNGD: this body; the card holds no E8M0 cast of one value.
    // Expected: the power of two of the bits, 0xff NaN: bits equal.
    WidenE8m0 = widen_e8m0: scalar (u8 => f64) self::from_e8m0;
    // RNGD: this body; the card holds no E8M0 cast of one value.
    // Expected: the binary exponent held in -127..=127, NaN, zero and
    // negative values at 0xff.
    NarrowE8m0 = narrow_e8m0: scalar (f64 => u8) self::e8m0;
    // RNGD: this body; the card widens 8-bit integers in its fetch alone.
    // Expected: the value sign-extended to 32 bits: bits equal.
    WidenI8 = widen_i8: scalar (i8 => i32) i32::from;
    // RNGD: this body; the card widens 16-bit integers in its fetch alone.
    // Expected: the value sign-extended to 32 bits: bits equal.
    WidenI16 = widen_i16: scalar (i16 => i32) i32::from;
    // RNGD: this body; the commit cast 0x12 (I8) reads a 32-bit integer lane
    // otherwise than this truncation.
    // Expected: the low eight bits of the value: bits equal.
    NarrowI8Wrapping = narrow_i8_wrapping: scalar (i32 => i8) self::low_i8;
    // RNGD: this body; the commit cast 0x13 (I16) reads a 32-bit integer
    // lane otherwise than this truncation.
    // Expected: the low sixteen bits of the value: bits equal.
    NarrowI16Wrapping = narrow_i16_wrapping: scalar (i32 => i16) self::low_i16;
    // RNGD: the commit cast 0x12 (I8) reads a 32-bit integer lane otherwise
    // than this clamp; the body runs on the host.
    // Expected: the value clamped to -128..=127.
    NarrowI8 = narrow_i8: saturate (i8);
    // RNGD: the commit cast 0x13 (I16) reads a 32-bit integer lane otherwise
    // than this clamp; the body runs on the host.
    // Expected: the value clamped to -32768..=32767.
    NarrowI16 = narrow_i16: saturate (i16);
    // RNGD: the run of widen_bf16, 16 bytes a fetch flit.
    // Expected: bits equal.
    WidenBf16Run = widen_bf16_run: run (u16 => f32) __widen_bf16;
    // RNGD: the run of narrow_bf16, 16 bytes a commit flit.
    // Expected: bits equal.
    NarrowBf16Run = narrow_bf16_run: run (f32 => u16) __narrow_bf16;
    // RNGD: kept on this body, as narrow_bf16_sat is.
    // Expected: bits equal.
    NarrowBf16SatRun = narrow_bf16_sat_run: run (f32 => u16) __narrow_bf16_sat;
    // RNGD: the run of widen_f16, 16 bytes a fetch flit.
    // Expected: bits equal.
    WidenF16Run = widen_f16_run: run (u16 => f32) __widen_f16;
    // RNGD: the run of narrow_f16, 16 bytes a commit flit.
    // Expected: bits equal.
    NarrowF16Run = narrow_f16_run: run (f32 => u16) __narrow_f16;
    // RNGD: kept on this body, as narrow_f16_sat is.
    // Expected: bits equal.
    NarrowF16SatRun = narrow_f16_sat_run: run (f32 => u16) __narrow_f16_sat;
    // RNGD: the run of widen_f8e4m3, 8 bytes a fetch flit.
    // Expected: bits equal.
    WidenF8e4m3Run = widen_f8e4m3_run: run (u8 => f32) __widen_f8e4m3;
    // RNGD: kept on this body, as narrow_f8e4m3 is.
    // Expected: the nearest E4M3 of each element, NaN at or past 480.
    NarrowF8e4m3Run = narrow_f8e4m3_run: run (f32 => u8) __narrow_f8e4m3;
    // RNGD: the run of narrow_f8e4m3_sat, 8 bytes a commit flit.
    // Expected: bits equal.
    NarrowF8e4m3SatRun = narrow_f8e4m3_sat_run: run (f32 => u8)
        __narrow_f8e4m3_sat;
    // RNGD: the run of widen_f8e5m2, 8 bytes a fetch flit.
    // Expected: bits equal.
    WidenF8e5m2Run = widen_f8e5m2_run: run (u8 => f32) __widen_f8e5m2;
    // RNGD: the run of narrow_f8e5m2, 8 bytes a commit flit.
    // Expected: bits equal.
    NarrowF8e5m2Run = narrow_f8e5m2_run: run (f32 => u8) __narrow_f8e5m2;
    // RNGD: kept on this body, as narrow_f8e5m2_sat is.
    // Expected: bits equal.
    NarrowF8e5m2SatRun = narrow_f8e5m2_sat_run: run (f32 => u8)
        __narrow_f8e5m2_sat;
    // RNGD: this body, one code a byte.
    // Expected: bits equal.
    WidenE2m1Run = widen_e2m1_run: run (u8 => f32) __widen_e2m1;
    // RNGD: this body, one code a byte.
    // Expected: bits equal.
    NarrowE2m1Run = narrow_e2m1_run: run (f32 => u8) __narrow_e2m1;
    // RNGD: this body.
    // Expected: bits equal.
    WidenE8m0Run = widen_e8m0_run: run (u8 => f64) __widen_e8m0;
    // RNGD: this body.
    // Expected: bits equal.
    NarrowE8m0Run = narrow_e8m0_run: run (f64 => u8) __narrow_e8m0;
    // RNGD: fetch conversion 4 (I8), no unit, commit cast 0 (I32).
    // Expected: each value sign-extended to 32 bits: bits equal.
    WidenI8Run = widen_i8_run: vectors (i8 => i32: vector::I32x4)
        self::widen_bytes;
    // RNGD: fetch conversion 5 (I16), no unit, commit cast 0 (I32).
    // Expected: each value sign-extended to 32 bits: bits equal.
    WidenI16Run = widen_i16_run: vectors (i16 => i32: vector::I32x4)
        self::widen_halves;
    // RNGD: this body; the commit casts of the card read a 32-bit integer
    // lane otherwise than this truncation.
    // Expected: the low eight bits of each value: bits equal.
    NarrowI8WrappingRun = narrow_i8_wrapping_run: run (i32 => i8)
        __narrow_i8_wrapping;
    // RNGD: this body; the commit casts of the card read a 32-bit integer
    // lane otherwise than this truncation.
    // Expected: the low sixteen bits of each value: bits equal.
    NarrowI16WrappingRun = narrow_i16_wrapping_run: run (i32 => i16)
        __narrow_i16_wrapping;
    // RNGD: the commit cast 0x12 (I8) of a 32-bit integer lane reads the lane
    // otherwise than this clamp (card answer apart from this body), so
    // polytime-machine-npu keeps this run on this body.
    // Expected: each value clamped to -128..=127.
    NarrowI8Run = narrow_i8_run: vectors (i32 => i8: vector::I8x16)
        self::narrow_sixteen;
    // RNGD: the commit cast 0x13 (I16) of a 32-bit integer lane reads the
    // lane otherwise than this clamp, so polytime-machine-npu keeps this run
    // on this body.
    // Expected: each value clamped to -32768..=32767.
    NarrowI16Run = narrow_i16_run: vectors (i32 => i16: vector::I16x8)
        self::narrow_eight;
    // RNGD: Logic cluster And (unit 1, Logic place 0) over a pair of runs
    // (register-file operand of alternating chunks), fetch and commit I32.
    // Expected: the bitwise and: bits equal.
    AndU32 = and_u32: zip (u32: U32x4) self::and_lanes;
    // RNGD: Logic cluster Or (unit 2, register-file module 0x02) over a pair
    // of runs, fetch and commit I32.
    // Expected: the bitwise or: bits equal.
    OrU32 = or_u32: zip (u32: U32x4) self::or_lanes;
    // RNGD: Xor unit (3) over a pair of runs, fetch and commit I32.
    // Expected: the bitwise exclusive or: bits equal.
    XorU32 = xor_u32: zip (u32: U32x4) self::xor_lanes;
    // RNGD: Lshift unit (4), the count in its scalar word, fetch and commit
    // I32.
    // Expected: each lane shifted left by the count modulo 32: bits equal.
    ShlU32 = shl_u32: shift (u32: U32x4) self::shl_lanes;
    // RNGD: Rshift unit (5), the count in its scalar word, fetch and commit
    // I32.
    // Expected: each lane shifted right, zero filled, by the count modulo
    // 32: bits equal.
    ShrU32 = shr_u32: shift (u32: U32x4) <U32x4 as vector::Shift<{ vector::Name::I32x4ShrU }>>::shift;
    // RNGD: this body; polytime-machine-npu spells the zero-filling shift of
    // the FXP cluster alone.
    // Expected: each lane shifted right, sign filled, by the count modulo
    // 32: bits equal.
    ShrI32 = shr_i32: shift (i32: vector::I32x4) <vector::I32x4 as vector::Shift<{ vector::Name::I32x4ShrS }>>::shift;
    // RNGD: FXP Add (unit 6, register-file module 0x06) over a pair of runs,
    // fetch and commit I32.
    // Expected: the wrapping 32-bit sum: bits equal.
    AddI32 = add_i32: zip (i32: vector::I32x4) <vector::I32x4 as vector::Zip<{ vector::Name::I32x4Add }>>::zip;
    // RNGD: FXP Mul (unit 8, register-file module 0x08) over a pair of runs,
    // fetch and commit I32.
    // Expected: the wrapping 32-bit product: bits equal.
    MulI32 = mul_i32: zip (i32: vector::I32x4) <vector::I32x4 as vector::Zip<{ vector::Name::I32x4Mul }>>::zip;
    // RNGD: Mul0 (unit 13), the factor in its scalar word, fetch and commit
    // F32.
    // Expected: each lane times the factor, rounded once: bits equal.
    ScaleF32 = scale_f32: scale (f32: vector::F32x4) <vector::F32x4 as vector::Zip<{ vector::Name::F32x4Mul }>>::zip;
    // RNGD: reduce unit FloatAdd (3) over each row of the run, the row width
    // in its length word, fetch F32 and commit one F32 a row.
    // Expected: the binary32 sum of each row in the order of the reduce
    // tree: equal to the fallback within the rounding of the summation
    // order, bits equal on exact sums.
    RowsSumF32Exact = rows_sum_f32_exact: rows (f32) <f32 as matrix::Sum<{ ::polyasm_plugin_math::Tolerance::Exact }>>::sum;
    // RNGD: reduce unit FloatMax (4) over each row, fetch F32 and commit one
    // F32 a row.
    // Expected: the maximum of each row, NaN when a lane is NaN: bits equal.
    RowsMaxF32Exact = rows_max_f32_exact: rows (f32) self::row_max_f32;
    // RNGD: this body; polytime-machine-npu spells the reduce unit FloatMax
    // alone among the row folds of binary32 lanes.
    // Expected: the minimum of each row, NaN when a lane is NaN: bits equal.
    RowsMinF32Exact = rows_min_f32_exact: rows (f32) self::row_min_f32;
    // RNGD: the Softmax row of the vector unit in the composition of the
    // official softmax Mains, a row a slice of the lead PE: the reduce unit
    // FloatMax (4) folds the largest element of each row into register row
    // 0, the Exp unit (12) writes `exp(x − max)` and the reduce unit FloatAdd
    // (3) its total into register row 1, and the FPU Div writes each
    // quotient; fetch and commit F32, one TUC Start of the Vector form a Main
    // between the DMA_W commands (opcode 22) that load and commit the rows
    // and the Wait (opcode 17).
    // Expected: the softmax of each row of `columns` elements, each element
    // within the bound class the name carries of the exact answer of this
    // body.
    RowsSoftmaxF32Exact = rows_softmax_f32_exact: rows_map (f32) <f32 as math::Elementary<{ ::polyasm_plugin_math::Tolerance::Exact }>>::softmax;
    // RNGD: reduce unit IntAdd (0) over each row, fetch I32 and commit one
    // I32 a row; polytime-machine-npu keeps this and rows_min_i32 on this
    // body, its Reduce fold holding F32 lanes.
    // Expected: the wrapping 32-bit sum of each row: bits equal.
    RowsSumI32 = rows_sum_i32: rows (i32) <i32 as matrix::Sum<{ ::polyasm_plugin_math::Tolerance::Exact }>>::sum;
    // RNGD: reduce unit IntMin (2) over each row, fetch I32 and commit one
    // I32 a row.
    // Expected: the minimum of each row: bits equal.
    RowsMinI32 = rows_min_i32: rows (i32) self::row_min_i32;
    // RNGD: this body; polytime-machine-npu keeps the 32-bit integer row
    // folds on the host, its Reduce fold holding F32 lanes.
    // Expected: the maximum of each row: bits equal.
    RowsMaxI32 = rows_max_i32: rows (i32) self::row_max_i32;
    // RNGD: the Reduce row, its statistic Main of the official RMS
    // statistic: each row a group of slices dealt over the fused PEs, Mul0
    // by 1 into the reduce unit FloatAdd (3) over the accesses of each
    // slice, the VRU fold of the slices of the row, the divider by the row
    // width, the answer cell of the first slice of each row into the output
    // (DMA_W opcode 22); fetch F32 or BF16, commit one F32 a row.
    // Expected: the binary32 mean of each row, the sum in the order of the
    // reduce tree, within the class the name carries of this body.
    RowsMeanF32Exact = rows_mean_f32_exact: rows (f32) self::row_mean_f32;
    // RNGD: this body; the Reduce row holds F32 lanes.
    // Expected: the wrapping 32-bit sum of each row over its count, toward
    // zero: bits equal.
    RowsMeanI32 = rows_mean_i32: rows (i32) self::row_mean_i32;
    // RNGD: the Start of the Route form (unit mask 51), route Transpose (12):
    // the transpose engine writes the block into slice SRAM by columns.
    // Expected: element (r, c) at (c, r): bits equal.
    TransposeU16 = transpose_u16: transpose (u16);
    // RNGD: the Start of the Route form (unit mask 51), route Transpose (12),
    // 32-bit elements.
    // Expected: element (r, c) at (c, r): bits equal.
    TransposeU32 = transpose_u32: transpose (u32);
    // RNGD: the tail flit of a run in slice SRAM: a DMA_W command (opcode 22)
    // whose direct descriptor takes a source stride of zero writes `rest`
    // into every lane of the flit (the fill of the memory set), and a second
    // direct descriptor moves the elements into its first lanes, so the
    // fetch of the vector unit reads one whole flit; every run of this set
    // pads its tail this way, and polytime-machine-npu keeps one lone vector
    // on this body, since one vector costs less on the host than one card
    // call.
    // Expected: the elements, then `rest` in each lane past them: bits equal.
    FillU32x4 = fill_u32x4: fill (u32: U32x4);
    // RNGD: the tail flit of fill_u32x4 over 32-bit integer lanes.
    // Expected: bits equal.
    FillI32x4 = fill_i32x4: fill (i32: vector::I32x4);
    // RNGD: the tail flit of fill_u32x4 over binary32 lanes.
    // Expected: bits equal.
    FillF32x4 = fill_f32x4: fill (f32: vector::F32x4);
    // RNGD: the tail flit of fill_u32x4 over 8-bit integer lanes.
    // Expected: bits equal.
    FillI8x16 = fill_i8x16: fill (i8: vector::I8x16);
    // RNGD: the tail flit of fill_u32x4 over 16-bit integer lanes.
    // Expected: bits equal.
    FillI16x8 = fill_i16x8: fill (i16: vector::I16x8);
    // RNGD: the Select row on the vector unit, as the official selections
    // compose it: the Branch compare of each condition lane with 0 writes all
    // ones where the lane differs from 0 (the Logic AND to 0, then the Logic
    // OR of all ones), then three alternating-run Logic Mains write
    // `b ^ (mask & (a ^ b))` (Xor unit 3, And unit 1), fetch and commit F32.
    // Expected: `a` where the condition differs from zero, NaN included, `b`
    // elsewhere: bits equal.
    SelectF32 = select_f32: select (f32: vector::F32x4);
    // RNGD: the Rotate row, a row a slice of the lead PE: the transfer
    // engines (DMA_W direct descriptors) write the rotary part of each row,
    // the row with its halves swapped, `[cos | cos]` and `[sin | sin]` into
    // slice SRAM; Mul0 (unit 13) negates the left half of the sines; one
    // alternating run on FMA (Mul) takes `x · [cos | cos]` and
    // `swapped · [−sin | sin]`, and Clip Add their sum; the elements past the
    // rotary width move by transfer; fetch and commit F32.
    // Expected: each product and the sum rounded once in binary32: bits
    // equal.
    RotateF32 = rotate_f32: rotate (f32: vector::F32x4);
    // RNGD: the Gated row, activation code 0 (Silu): the FPU Sigmoid (code
    // 6) of the gate, Mul0 of it with the gate the register-file reader
    // holds, the activation committed in F32, then one alternating-run FMA
    // Main (Mul) of the activation and the up run.
    // Expected: `sigmoid(g) · g · u` within the tolerance of the official EDF
    // task of the sigmoid.
    GatedSiluF32Exact = gated_silu_f32_exact: gated (f32) self::silu;
    // RNGD: the Gated row, activation code 1 (GELU of erf): Mul0 of the gate
    // by 1/√2, the FPU Erf (code 7), FMA Add of 1, Mul1 of it with the gate
    // and the divider by 2, then the FMA Main (Mul) with the up run.
    // Expected: `((erf(g/√2) + 1) · g) / 2 · u` within the tolerance of the
    // official EDF task of erf.
    GatedGeluF32Exact = gated_gelu_f32_exact: gated (f32) self::gelu;
    // RNGD: the Gated row, activation code 3 (Sigmoid): the FPU Sigmoid (code
    // 6) of the gate, then the FMA Main (Mul) with the up run.
    // Expected: `sigmoid(g) · u` within the tolerance of the official EDF
    // task of the sigmoid.
    GatedSigmoidF32Exact = gated_sigmoid_f32_exact: gated (f32)
        <f32 as math::Elementary<{ ::polyasm_plugin_math::Tolerance::Exact }>>::sigmoid;
    // RNGD: the Gated row, activation code 4 (ReLU): Clip Max of the gate
    // with 0, then the FMA Main (Mul) with the up run.
    // Expected: `max(g, 0) · u`: bits equal.
    GatedReluF32Exact = gated_relu_f32_exact: gated (f32) self::relu;
    // RNGD: the Gated row of the bounded form: a Clip pass of Clip Min at
    // `limit` over the gate, Mul0 of the bounded gate by `alpha`, the FPU
    // Sigmoid (code 6) and Mul1 with the bounded gate, then the FMA Main
    // (Mul) whose up run takes Clip Max at `−limit`, Clip Min at `limit` and
    // Clip Add of 1 ahead of the product.
    // Expected: within the tolerance of the official EDF task of the
    // sigmoid; every bound and the offset exact.
    GatedClampedSiluF32Exact = gated_clamped_silu_f32_exact: clamped (f32);
    // RNGD: the Normalize row with RMS statistics, in the composition of the
    // official RMS Mains, a row a group of slices dealt over the fused PEs:
    // Mul0 of each element by itself, the row fold, the divider by the
    // width, Clip Add of epsilon and the VRU fold of the group into one
    // 8-byte cell; the FPU square root and the divider of 1.0 into the
    // register file; then Mul0 of each element by the row's reciprocal root
    // and Mul1 by the gain.
    // Expected: the square sum within the rounding of its summation order,
    // every later step rounded once as here.
    RmsNormF32Exact = rms_norm_f32_exact: norm (f32: vector::F32x4);
    // RNGD: the Normalize row with RMS statistics and its offset attribute,
    // the composition of rms_norm_f32_exact whose Mul1 takes the gain plus
    // one: the FMA AddF of 1.0 to each gain element ahead of Mul1.
    // Expected: the square sum within the rounding of its summation order,
    // the gain plus one and every later step rounded once as here.
    RmsNormOffsetF32Exact = rms_norm_offset_f32_exact: norm_offset (f32: vector::F32x4);
    // RNGD: the Normalize row with Layer statistics, in the composition of
    // the official RMS Mains with the Layer steps: the row fold and the
    // divider by the width into register row 0 (the mean), FMA SubF of that
    // register value from each element (the centred row), then the mean
    // square of the centred row as rms_norm_f32_exact forms it, its reciprocal
    // root into the register file, Mul0 by the root, Mul1 by the gain row
    // and FMA AddF of the shift row from the register rows.
    // Expected: the mean and the square sum within the rounding of their
    // summation order, every later step rounded once as here.
    LayerNormF32Exact = layer_norm_f32_exact: layer (f32: vector::F32x4);
    // RNGD: the Normalize row with RMS statistics and the residual record:
    // the alternating run on Clip Add sums each element with its residual
    // and the commit writes the sum back over the input record, then the
    // RMS Mains of rms_norm_f32_exact run over that sum in the same Start.
    // Expected: every sum bits equal, the normalization as rms_norm_f32_exact.
    ResidualRmsNormF32Exact = residual_rms_norm_f32_exact: residual (f32: vector::F32x4) __rms_norm_f32_exact;
    // RNGD: the Quantize row, a row a slice of the lead PE: each row's scale
    // into the cell of its slice and register row 0; each element over the
    // scale on the divider, bounded to the codes by Clip Max and Clip Min,
    // the nearest integer of each lane (FP to FXP, half away from zero)
    // through the VRU cast to 8-bit integers (0x12), as the official
    // quantization Mains commit their codes.
    // Expected: bits equal.
    QuantizeI8F32 = quantize_i8_f32: quantize (f32 => i8);
    // RNGD: the Scan row (Sum) along the last axis, a row a slice of the lead
    // PE, by log-step prefixes: each row in a slot behind the identity 0
    // over the largest shift; pass `s` copies each row from `s` elements back
    // into the second run and the alternating run adds the two runs into
    // the third, the shifts doubling.
    // Expected: each running sum within the rounding of its summation order.
    ScanSumF32Exact = scan_sum_f32_exact: scan (f32) self::plus;
    // RNGD: the Scan row (Product), the passes of scan_sum_f32_exact with the
    // identity 1 and the alternating-run product.
    // Expected: each running product within the rounding of its order.
    ScanProductF32Exact = scan_product_f32_exact: scan (f32) self::times;
    // RNGD: the Scan row (Largest), the passes of scan_sum_f32_exact with the
    // identity −∞ and the alternating-run maximum.
    // Expected: each running maximum: bits equal on values apart from NaN.
    ScanLargestF32Exact = scan_largest_f32_exact: scan (f32) f32::maximum;
    // RNGD: the Scan row (Smallest), the passes of scan_sum_f32_exact with the
    // identity +∞ and the alternating-run minimum.
    // Expected: each running minimum: bits equal on values apart from NaN.
    ScanSmallestF32Exact = scan_smallest_f32_exact: scan (f32) f32::minimum;
    // RNGD: the Scan row (Sum) with the reverse word, a row a slice of the
    // lead PE, by log-step suffixes: each row in a slot ahead of the identity
    // 0 over the largest shift; pass `s` copies each row from `s` elements
    // ahead into the second run and the alternating run adds the two runs
    // into the third, the shifts doubling.
    // Expected: each running sum within the rounding of its summation order.
    ScanSumReverseF32Exact = scan_sum_reverse_f32_exact: scan_reverse (f32) self::plus;
    // RNGD: the Scan row (Product) with the reverse word, the passes of
    // scan_sum_reverse_f32_exact with the identity 1 and the alternating-run
    // product.
    // Expected: each running product within the rounding of its order.
    ScanProductReverseF32Exact = scan_product_reverse_f32_exact: scan_reverse (f32) self::times;
    // RNGD: the Scan row (Largest) with the reverse word, the passes of
    // scan_sum_reverse_f32_exact with the identity −∞ and the alternating-run
    // maximum.
    // Expected: each running maximum: bits equal on values apart from NaN.
    ScanLargestReverseF32Exact = scan_largest_reverse_f32_exact: scan_reverse (f32) f32::maximum;
    // RNGD: the Scan row (Smallest) with the reverse word, the passes of
    // scan_sum_reverse_f32_exact with the identity +∞ and the alternating-run
    // minimum.
    // Expected: each running minimum: bits equal on values apart from NaN.
    ScanSmallestReverseF32Exact = scan_smallest_reverse_f32_exact: scan_reverse (f32) f32::minimum;
    // RNGD: each function within a tolerance below is the exact function it
    // names under a bound on its rounding; polytime-machine-npu runs the
    // Milli forms of the gated, norm, scan, rows sum, rows mean and rows
    // softmax functions and the Micro form of rows softmax on the card road
    // the comment of that exact function names, the fold order of the card
    // inside the bound, and every other form on the exact body.
    // Expected: each value within one part in a thousand of the exact
    // function for Milli, one part in a million for Micro.
    GatedSiluF32WithinMilli = gated_silu_f32_within_milli:
        within (g: &[f32], u: &[f32], y: &mut [f32]) __gated_silu_f32_exact;
    GatedGeluF32WithinMilli = gated_gelu_f32_within_milli:
        within (g: &[f32], u: &[f32], y: &mut [f32]) __gated_gelu_f32_exact;
    GatedSigmoidF32WithinMilli = gated_sigmoid_f32_within_milli:
        within (g: &[f32], u: &[f32], y: &mut [f32]) __gated_sigmoid_f32_exact;
    GatedReluF32WithinMilli = gated_relu_f32_within_milli:
        within (g: &[f32], u: &[f32], y: &mut [f32]) __gated_relu_f32_exact;
    GatedClampedSiluF32WithinMilli = gated_clamped_silu_f32_within_milli:
        within (alpha: f32, limit: f32, g: &[f32], u: &[f32], y: &mut [f32])
        __gated_clamped_silu_f32_exact;
    RmsNormF32WithinMilli = rms_norm_f32_within_milli:
        within (epsilon: f32, columns: usize, x: &[f32], gain: &[f32], y: &mut [f32])
        __rms_norm_f32_exact;
    RmsNormOffsetF32WithinMilli = rms_norm_offset_f32_within_milli:
        within (epsilon: f32, columns: usize, x: &[f32], gain: &[f32], y: &mut [f32])
        __rms_norm_offset_f32_exact;
    LayerNormF32WithinMilli = layer_norm_f32_within_milli:
        within (
            epsilon: f32,
            columns: usize,
            x: &[f32],
            gain: &[f32],
            shift: &[f32],
            y: &mut [f32],
        ) __layer_norm_f32_exact;
    ResidualRmsNormF32WithinMilli = residual_rms_norm_f32_within_milli:
        within (
            epsilon: f32,
            columns: usize,
            x: &mut [f32],
            residual: &[f32],
            gain: &[f32],
            y: &mut [f32],
        ) __residual_rms_norm_f32_exact;
    ScanSumF32WithinMilli = scan_sum_f32_within_milli:
        within (columns: usize, x: &[f32], y: &mut [f32]) __scan_sum_f32_exact;
    ScanProductF32WithinMilli = scan_product_f32_within_milli:
        within (columns: usize, x: &[f32], y: &mut [f32]) __scan_product_f32_exact;
    ScanLargestF32WithinMilli = scan_largest_f32_within_milli:
        within (columns: usize, x: &[f32], y: &mut [f32]) __scan_largest_f32_exact;
    ScanSmallestF32WithinMilli = scan_smallest_f32_within_milli:
        within (columns: usize, x: &[f32], y: &mut [f32]) __scan_smallest_f32_exact;
    ScanSumReverseF32WithinMilli = scan_sum_reverse_f32_within_milli:
        within (columns: usize, x: &[f32], y: &mut [f32]) __scan_sum_reverse_f32_exact;
    ScanProductReverseF32WithinMilli = scan_product_reverse_f32_within_milli:
        within (columns: usize, x: &[f32], y: &mut [f32])
        __scan_product_reverse_f32_exact;
    ScanLargestReverseF32WithinMilli = scan_largest_reverse_f32_within_milli:
        within (columns: usize, x: &[f32], y: &mut [f32])
        __scan_largest_reverse_f32_exact;
    ScanSmallestReverseF32WithinMilli = scan_smallest_reverse_f32_within_milli:
        within (columns: usize, x: &[f32], y: &mut [f32])
        __scan_smallest_reverse_f32_exact;
    GatedSiluF32WithinMicro = gated_silu_f32_within_micro:
        within (g: &[f32], u: &[f32], y: &mut [f32]) __gated_silu_f32_exact;
    GatedGeluF32WithinMicro = gated_gelu_f32_within_micro:
        within (g: &[f32], u: &[f32], y: &mut [f32]) __gated_gelu_f32_exact;
    GatedSigmoidF32WithinMicro = gated_sigmoid_f32_within_micro:
        within (g: &[f32], u: &[f32], y: &mut [f32]) __gated_sigmoid_f32_exact;
    GatedReluF32WithinMicro = gated_relu_f32_within_micro:
        within (g: &[f32], u: &[f32], y: &mut [f32]) __gated_relu_f32_exact;
    GatedClampedSiluF32WithinMicro = gated_clamped_silu_f32_within_micro:
        within (alpha: f32, limit: f32, g: &[f32], u: &[f32], y: &mut [f32])
        __gated_clamped_silu_f32_exact;
    RmsNormF32WithinMicro = rms_norm_f32_within_micro:
        within (epsilon: f32, columns: usize, x: &[f32], gain: &[f32], y: &mut [f32])
        __rms_norm_f32_exact;
    RmsNormOffsetF32WithinMicro = rms_norm_offset_f32_within_micro:
        within (epsilon: f32, columns: usize, x: &[f32], gain: &[f32], y: &mut [f32])
        __rms_norm_offset_f32_exact;
    LayerNormF32WithinMicro = layer_norm_f32_within_micro:
        within (
            epsilon: f32,
            columns: usize,
            x: &[f32],
            gain: &[f32],
            shift: &[f32],
            y: &mut [f32],
        ) __layer_norm_f32_exact;
    ResidualRmsNormF32WithinMicro = residual_rms_norm_f32_within_micro:
        within (
            epsilon: f32,
            columns: usize,
            x: &mut [f32],
            residual: &[f32],
            gain: &[f32],
            y: &mut [f32],
        ) __residual_rms_norm_f32_exact;
    ScanSumF32WithinMicro = scan_sum_f32_within_micro:
        within (columns: usize, x: &[f32], y: &mut [f32]) __scan_sum_f32_exact;
    ScanProductF32WithinMicro = scan_product_f32_within_micro:
        within (columns: usize, x: &[f32], y: &mut [f32]) __scan_product_f32_exact;
    ScanLargestF32WithinMicro = scan_largest_f32_within_micro:
        within (columns: usize, x: &[f32], y: &mut [f32]) __scan_largest_f32_exact;
    ScanSmallestF32WithinMicro = scan_smallest_f32_within_micro:
        within (columns: usize, x: &[f32], y: &mut [f32]) __scan_smallest_f32_exact;
    ScanSumReverseF32WithinMicro = scan_sum_reverse_f32_within_micro:
        within (columns: usize, x: &[f32], y: &mut [f32]) __scan_sum_reverse_f32_exact;
    ScanProductReverseF32WithinMicro = scan_product_reverse_f32_within_micro:
        within (columns: usize, x: &[f32], y: &mut [f32])
        __scan_product_reverse_f32_exact;
    ScanLargestReverseF32WithinMicro = scan_largest_reverse_f32_within_micro:
        within (columns: usize, x: &[f32], y: &mut [f32])
        __scan_largest_reverse_f32_exact;
    ScanSmallestReverseF32WithinMicro = scan_smallest_reverse_f32_within_micro:
        within (columns: usize, x: &[f32], y: &mut [f32])
        __scan_smallest_reverse_f32_exact;
    RowsSumF32WithinMilli = rows_sum_f32_within_milli:
        within (columns: usize, a: &[f32], y: &mut [f32])
        __rows_sum_f32_exact;
    RowsSumF32WithinMicro = rows_sum_f32_within_micro:
        within (columns: usize, a: &[f32], y: &mut [f32])
        __rows_sum_f32_exact;
    RowsMaxF32WithinMilli = rows_max_f32_within_milli:
        within (columns: usize, a: &[f32], y: &mut [f32])
        __rows_max_f32_exact;
    RowsMaxF32WithinMicro = rows_max_f32_within_micro:
        within (columns: usize, a: &[f32], y: &mut [f32])
        __rows_max_f32_exact;
    RowsMinF32WithinMilli = rows_min_f32_within_milli:
        within (columns: usize, a: &[f32], y: &mut [f32])
        __rows_min_f32_exact;
    RowsMinF32WithinMicro = rows_min_f32_within_micro:
        within (columns: usize, a: &[f32], y: &mut [f32])
        __rows_min_f32_exact;
    RowsMeanF32WithinMilli = rows_mean_f32_within_milli:
        within (columns: usize, a: &[f32], y: &mut [f32])
        __rows_mean_f32_exact;
    RowsMeanF32WithinMicro = rows_mean_f32_within_micro:
        within (columns: usize, a: &[f32], y: &mut [f32])
        __rows_mean_f32_exact;
    RowsSoftmaxF32WithinMilli = rows_softmax_f32_within_milli:
        within (columns: usize, x: &[f32], y: &mut [f32])
        __rows_softmax_f32_exact;
    RowsSoftmaxF32WithinMicro = rows_softmax_f32_within_micro:
        within (columns: usize, x: &[f32], y: &mut [f32])
        __rows_softmax_f32_exact;
    // RNGD: the dequantization of the official mid_tokenwise_moe tasks
    // (mxfp4.py:717-781) on the vector units of the fused PEs: the pair table
    // (eight bytes a slice) and its table load on context 1, the code rows
    // and the exponent span; the exponent Main on the second Main context
    // turns each exponent into the signed word `e − 127` and the shift Main
    // into its exponent delta, the register file load places the words, and
    // the dequantization Main fetches each code byte as its E4M3 pair, adds
    // the exponent and commits BF16 (VRU cast 0x16); the BF16 rows leave one
    // transfer a PE.
    // Expected: each value exact in BF16 for every exponent below 255: bits
    // equal.
    DequantizeMxfp4Bf16 = dequantize_mxfp4_bf16: dequantize (u16)
        <Bf16 as crate::Encoding>::narrow;
    // RNGD: the Top K row in the composition of the official selection, a
    // row a slice of the lead PE: the rows, the zero flit and the integer and
    // FP32 column labels into each slice; per rank the largest value into
    // register row 0 (FloatMax fold of the reduce unit), the distance
    // `max − v` (Mul0 by −1, FMA AddF), the label keys (the sentinel past
    // the row where the distance exceeds 0, Logic AND under Branch Greater,
    // Logic OR of the labels), the first column into register row 1 (IntMin
    // fold), the value and the position into flit `r` of the value and
    // position runs, and the removal of that cell (its value the lowest
    // finite value, added by the alternating run on Clip Add); lane 0 of
    // flit `r` moves into column `r` of each output row.
    // Expected: values and positions bits equal on rows of finite values
    // above the lowest finite value.
    TopLargestF32 = top_largest_f32: top (f32) self::above;
    // RNGD: the Top K row of top_largest_f32 over the negated rows (Mul0 by
    // −1 ahead of the passes and on the value of each rank).
    // Expected: values and positions bits equal on rows of finite values
    // below the largest finite value.
    TopSmallestF32 = top_smallest_f32: top (f32) self::below;
    // RNGD: the Compact row on the vector unit and the transfer engines, in
    // the compositions of the official selections, running folds and takes,
    // the mask walk over the slices of the lead PE: (1) the Branch compare of
    // each mask element with 0, the Logic AND to 0 and the Logic OR of all
    // ones, and the Logic AND with the bits of 1.0 write each FP32 selection;
    // (2) the running Sum of the Scan row and the fold of the rows ahead
    // count the selected elements up to each one; (3) Clip Add of `−1 − E`,
    // the Logic AND with the mask, Clip Add of `E` and Clip Min of `E` write
    // `s − 1` for each selected element and the dump row `E` elsewhere, Mul0
    // by the element bytes and the FP to FXP conversion the byte offsets;
    // (4) the take descriptors of the Scatter row (DMA_W, Destination Offset
    // mode) move each value (Selection 0) into its row; (5) the last running
    // sum, through FP to FXP, the count.
    // Expected: the selected values in order and the count: bits equal.
    CompactF32 = compact_f32: compact (f32);
    // RNGD: the Compact row of compact_f32 under Selection 2: the take
    // descriptors move each position of the sequence block into its row.
    // Expected: the selected positions in order and the count: bits equal.
    CompactPositionsF32 = compact_positions_f32: positions (f32);
    // RNGD: the address generation of the window transfers of the Pooling
    // and the Convolution rows: one DMA_W direct descriptor a kernel
    // position whose loop axes step the output positions by the stride of
    // the window and whose base adds the kernel position times the dilation
    // less the padding, its extents cut to the output positions within the
    // input; a lone position costs less on the host than one card call, so
    // polytime-machine-npu keeps it on this body.
    // Expected: the offset of the reached position, or OUTSIDE: bits equal.
    WindowReach = window_reach: reach ();
    // RNGD: the Pooling row (Window Fold 0), a channel a slice of the lead
    // PE: transfers with the strides of the window gather the window
    // positions of each output position, one transfer a kernel position over
    // the output positions whose window position lies within the input,
    // into a region of its own that holds −∞ elsewhere; the alternating runs
    // fold the regions in kernel order on Clip Max.
    // Expected: the largest element of each window: bits equal on values
    // apart from NaN.
    PoolLargestF32 = pool_largest_f32: pool (f32)
        f32::NEG_INFINITY, f32::max, self::kept;
    // RNGD: the Pooling row (Window Fold 1): the gathers of pool_largest_f32
    // into regions that hold 0 elsewhere, the alternating runs on Clip Add in
    // kernel order, and a vector Start that divides each sum by the count of
    // its positions within the input on the divider.
    // Expected: bits equal apart from the sign of a zero sum.
    PoolMeanF32 = pool_mean_f32: pool (f32) 0.0, self::plus, self::inside_mean;
    // RNGD: the Pooling row (Window Fold 2): the sums of pool_mean_f32 over
    // the count of every position of the window, padding included.
    // Expected: bits equal apart from the sign of a zero sum.
    PoolMeanPaddedF32 = pool_mean_padded_f32: pool (f32)
        0.0, self::plus, self::volume_mean;
}
